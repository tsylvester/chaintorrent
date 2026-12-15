//! Reusable `test-support` owned-object `Overrides` and `build_bls12_381_arkworks_*` builders for [`super`].

#![allow(clippy::expect_used)]

use crate::pairing_trait::{
    GroupElementBuilderOverrides, PairingScalarBuilderOverrides, build_g1_element,
    build_g2_element, build_pairing_scalar,
};

use super::interface::{
    Bls12_381ArkworksCapability, Bls12_381ArkworksConstructorParams, Bls12_381ArkworksG1Element,
    Bls12_381ArkworksG2Element, Bls12_381ArkworksScalar,
};

/// Optional field overrides for [`build_bls12_381_arkworks_constructor_params`] and [`build_bls12_381_arkworks_capability`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Bls12_381ArkworksConstructorParamsOverrides;

/// Builds valid [`Bls12_381ArkworksConstructorParams`].
#[must_use]
pub const fn build_bls12_381_arkworks_constructor_params(
    _overrides: Bls12_381ArkworksConstructorParamsOverrides,
) -> Bls12_381ArkworksConstructorParams {
    Bls12_381ArkworksConstructorParams
}

/// Builds a real validated [`Bls12_381ArkworksCapability`] via [`Bls12_381ArkworksCapability::try_new`].
#[must_use]
pub fn build_bls12_381_arkworks_capability(
    overrides: Bls12_381ArkworksConstructorParamsOverrides,
) -> Bls12_381ArkworksCapability {
    Bls12_381ArkworksCapability::try_new(build_bls12_381_arkworks_constructor_params(overrides))
        .expect("BLS12-381 arkworks capability constructor parameters satisfy curve invariants")
}

/// Optional seed override for [`build_bls12_381_arkworks_scalar`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Bls12_381ArkworksScalarOverrides {
    /// Optional replacement deterministic `u64` scalar seed (`7` by default via [`build_pairing_scalar`]).
    pub seed: Option<u64>,
}

/// Builds a deterministic canonical [`Bls12_381ArkworksScalar`] delegating to [`build_pairing_scalar`].
#[must_use]
pub fn build_bls12_381_arkworks_scalar(
    overrides: Bls12_381ArkworksScalarOverrides,
) -> Bls12_381ArkworksScalar {
    let capability =
        build_bls12_381_arkworks_capability(Bls12_381ArkworksConstructorParamsOverrides);
    build_pairing_scalar(
        &capability,
        PairingScalarBuilderOverrides {
            seed: overrides.seed,
        },
    )
}

/// Optional seed override for [`build_bls12_381_arkworks_g1_element`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Bls12_381ArkworksG1ElementOverrides {
    /// Optional replacement deterministic `u64` generator-multiplier seed (`11` by default via [`build_g1_element`]).
    pub seed: Option<u64>,
}

/// Builds a deterministic prime-subgroup [`Bls12_381ArkworksG1Element`] delegating to [`build_g1_element`].
#[must_use]
pub fn build_bls12_381_arkworks_g1_element(
    overrides: Bls12_381ArkworksG1ElementOverrides,
) -> Bls12_381ArkworksG1Element {
    let capability =
        build_bls12_381_arkworks_capability(Bls12_381ArkworksConstructorParamsOverrides);
    build_g1_element(
        &capability,
        GroupElementBuilderOverrides {
            seed: overrides.seed,
        },
    )
}

/// Optional seed override for [`build_bls12_381_arkworks_g2_element`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Bls12_381ArkworksG2ElementOverrides {
    /// Optional replacement deterministic `u64` generator-multiplier seed (`11` by default via [`build_g2_element`]).
    pub seed: Option<u64>,
}

/// Builds a deterministic prime-subgroup [`Bls12_381ArkworksG2Element`] delegating to [`build_g2_element`].
#[must_use]
pub fn build_bls12_381_arkworks_g2_element(
    overrides: Bls12_381ArkworksG2ElementOverrides,
) -> Bls12_381ArkworksG2Element {
    let capability =
        build_bls12_381_arkworks_capability(Bls12_381ArkworksConstructorParamsOverrides);
    build_g2_element(
        &capability,
        GroupElementBuilderOverrides {
            seed: overrides.seed,
        },
    )
}
