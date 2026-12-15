//! Reusable `test-support` owned-object `Overrides` and deterministic `build_bls12_381_halo2curves_*` builders for [`super`].

#![allow(clippy::expect_used)]

use crate::pairing_trait::{
    GroupElementBuilderOverrides, PairingScalarBuilderOverrides, build_g1_element,
    build_g2_element, build_pairing_scalar,
};

use super::interface::{
    Bls12_381Halo2CurvesG1Element, Bls12_381Halo2CurvesG2Element, Bls12_381Halo2CurvesPairing,
    Bls12_381Halo2CurvesPairingConstructorParams, Bls12_381Halo2CurvesScalar,
};

/// Optional field overrides for [`build_bls12_381_halo2curves_pairing_constructor_params`] and [`build_bls12_381_halo2curves_pairing`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Bls12_381Halo2CurvesPairingConstructorParamsOverrides;

/// Builds valid [`Bls12_381Halo2CurvesPairingConstructorParams`].
#[must_use]
pub const fn build_bls12_381_halo2curves_pairing_constructor_params(
    _overrides: Bls12_381Halo2CurvesPairingConstructorParamsOverrides,
) -> Bls12_381Halo2CurvesPairingConstructorParams {
    Bls12_381Halo2CurvesPairingConstructorParams
}

/// Builds a real validated [`Bls12_381Halo2CurvesPairing`] via [`Bls12_381Halo2CurvesPairing::try_new`].
#[must_use]
pub fn build_bls12_381_halo2curves_pairing(
    overrides: Bls12_381Halo2CurvesPairingConstructorParamsOverrides,
) -> Bls12_381Halo2CurvesPairing {
    Bls12_381Halo2CurvesPairing::try_new(build_bls12_381_halo2curves_pairing_constructor_params(
        overrides,
    ))
    .expect(
        "BLS12-381 halo2curves pairing declaration and nonzero 3^{-1} mod r adaptation scalar are valid curve invariants",
    )
}

/// Optional seed overrides for [`build_bls12_381_halo2curves_scalar`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Bls12_381Halo2CurvesScalarOverrides {
    /// Optional replacement `u64` scalar seed index (`7` by default via [`build_pairing_scalar`]).
    pub seed: Option<u64>,
}

/// Builds a deterministic canonical [`Bls12_381Halo2CurvesScalar`] delegating to [`build_pairing_scalar`].
#[must_use]
pub fn build_bls12_381_halo2curves_scalar(
    overrides: Bls12_381Halo2CurvesScalarOverrides,
) -> Bls12_381Halo2CurvesScalar {
    let capability =
        build_bls12_381_halo2curves_pairing(Bls12_381Halo2CurvesPairingConstructorParamsOverrides);
    build_pairing_scalar(
        &capability,
        PairingScalarBuilderOverrides {
            seed: overrides.seed,
        },
    )
}

/// Optional seed overrides for [`build_bls12_381_halo2curves_g1_element`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Bls12_381Halo2CurvesG1ElementOverrides {
    /// Optional replacement `u64` generator-multiplier seed index (`11` by default via [`build_g1_element`]).
    pub seed: Option<u64>,
}

/// Builds a deterministic prime-subgroup [`Bls12_381Halo2CurvesG1Element`] delegating to [`build_g1_element`].
#[must_use]
pub fn build_bls12_381_halo2curves_g1_element(
    overrides: Bls12_381Halo2CurvesG1ElementOverrides,
) -> Bls12_381Halo2CurvesG1Element {
    let capability =
        build_bls12_381_halo2curves_pairing(Bls12_381Halo2CurvesPairingConstructorParamsOverrides);
    build_g1_element(
        &capability,
        GroupElementBuilderOverrides {
            seed: overrides.seed,
        },
    )
}

/// Optional seed overrides for [`build_bls12_381_halo2curves_g2_element`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Bls12_381Halo2CurvesG2ElementOverrides {
    /// Optional replacement `u64` generator-multiplier seed index (`11` by default via [`build_g2_element`]).
    pub seed: Option<u64>,
}

/// Builds a deterministic prime-subgroup [`Bls12_381Halo2CurvesG2Element`] delegating to [`build_g2_element`].
#[must_use]
pub fn build_bls12_381_halo2curves_g2_element(
    overrides: Bls12_381Halo2CurvesG2ElementOverrides,
) -> Bls12_381Halo2CurvesG2Element {
    let capability =
        build_bls12_381_halo2curves_pairing(Bls12_381Halo2CurvesPairingConstructorParamsOverrides);
    build_g2_element(
        &capability,
        GroupElementBuilderOverrides {
            seed: overrides.seed,
        },
    )
}
