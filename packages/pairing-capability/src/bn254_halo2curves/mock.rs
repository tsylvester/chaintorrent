//! Reusable `test-support` `Overrides` and `build_bn254_halo2curves_*` builders for [`super`] owned types.

#![allow(clippy::expect_used)]

use crate::pairing_trait::{
    DecodeScalarParams, DecodeScalarPayload, GroupConstantParams, GroupConstantPayload,
    GroupScalarMulParams, GroupScalarMulPayload, IPairingCapability, SCALAR_CANONICAL_BYTES,
    ScalarZeroPolicy,
};

use super::interface::{
    Bn254Halo2CurvesG1Element, Bn254Halo2CurvesG2Element, Bn254Halo2CurvesPairing,
    Bn254Halo2CurvesPairingConstructorParams, Bn254Halo2CurvesScalar,
};

const DEFAULT_BN254_HALO2CURVES_SCALAR_SEED: u64 = 7;
const DEFAULT_BN254_HALO2CURVES_G1_ELEMENT_SEED: u64 = 11;
const DEFAULT_BN254_HALO2CURVES_G2_ELEMENT_SEED: u64 = 13;

/// Optional field overrides for [`build_bn254_halo2curves_pairing_constructor_params`] and [`build_bn254_halo2curves_pairing`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Bn254Halo2CurvesPairingConstructorParamsOverrides;

/// Builds [`Bn254Halo2CurvesPairingConstructorParams`].
#[must_use]
pub const fn build_bn254_halo2curves_pairing_constructor_params(
    _overrides: Bn254Halo2CurvesPairingConstructorParamsOverrides,
) -> Bn254Halo2CurvesPairingConstructorParams {
    Bn254Halo2CurvesPairingConstructorParams
}

/// Builds a validated real [`Bn254Halo2CurvesPairing`] adapter via [`Bn254Halo2CurvesPairing::try_new`].
#[must_use]
pub fn build_bn254_halo2curves_pairing(
    overrides: Bn254Halo2CurvesPairingConstructorParamsOverrides,
) -> Bn254Halo2CurvesPairing {
    Bn254Halo2CurvesPairing::try_new(build_bn254_halo2curves_pairing_constructor_params(
        overrides,
    ))
    .expect("BN254 halo2curves capability declaration constants satisfy curve invariants")
}

fn scalar_seed_be_bytes(seed: u64) -> [u8; SCALAR_CANONICAL_BYTES] {
    let mut bytes = [0_u8; SCALAR_CANONICAL_BYTES];
    bytes[24..SCALAR_CANONICAL_BYTES].copy_from_slice(&seed.to_be_bytes());
    bytes
}

/// Seed override for [`build_bn254_halo2curves_scalar`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Bn254Halo2CurvesScalarOverrides {
    /// Optional replacement `u64` scalar seed (`7` by default).
    pub seed: Option<u64>,
}

/// Builds a deterministic canonical [`Bn254Halo2CurvesScalar`] via [`IPairingCapability::decode_scalar`].
#[must_use]
pub fn build_bn254_halo2curves_scalar(
    overrides: Bn254Halo2CurvesScalarOverrides,
) -> Bn254Halo2CurvesScalar {
    let capability =
        build_bn254_halo2curves_pairing(Bn254Halo2CurvesPairingConstructorParamsOverrides);
    let seed_bytes = scalar_seed_be_bytes(
        overrides
            .seed
            .unwrap_or(DEFAULT_BN254_HALO2CURVES_SCALAR_SEED),
    );
    capability
        .decode_scalar(
            DecodeScalarParams {
                zero_policy: ScalarZeroPolicy::Allow,
            },
            DecodeScalarPayload { bytes: &seed_bytes },
        )
        .expect("u64 big-endian seed bytes lie strictly below the BN254 prime subgroup order")
}

/// Seed override for [`build_bn254_halo2curves_g1_element`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Bn254Halo2CurvesG1ElementOverrides {
    /// Optional replacement `u64` generator-multiplier scalar seed (`11` by default).
    pub seed: Option<u64>,
}

/// Builds a deterministic prime-subgroup [`Bn254Halo2CurvesG1Element`] (`[seed] G1`) via `g1_generator` and `g1_mul`.
#[must_use]
pub fn build_bn254_halo2curves_g1_element(
    overrides: Bn254Halo2CurvesG1ElementOverrides,
) -> Bn254Halo2CurvesG1Element {
    let capability =
        build_bn254_halo2curves_pairing(Bn254Halo2CurvesPairingConstructorParamsOverrides);
    let scalar = build_bn254_halo2curves_scalar(Bn254Halo2CurvesScalarOverrides {
        seed: Some(
            overrides
                .seed
                .unwrap_or(DEFAULT_BN254_HALO2CURVES_G1_ELEMENT_SEED),
        ),
    });
    let generator = capability.g1_generator(GroupConstantParams, GroupConstantPayload);
    capability.g1_mul(
        GroupScalarMulParams,
        GroupScalarMulPayload {
            element: &generator,
            scalar: &scalar,
        },
    )
}

/// Seed override for [`build_bn254_halo2curves_g2_element`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Bn254Halo2CurvesG2ElementOverrides {
    /// Optional replacement `u64` generator-multiplier scalar seed (`13` by default).
    pub seed: Option<u64>,
}

/// Builds a deterministic prime-subgroup [`Bn254Halo2CurvesG2Element`] (`[seed] G2`) via `g2_generator` and `g2_mul`.
#[must_use]
pub fn build_bn254_halo2curves_g2_element(
    overrides: Bn254Halo2CurvesG2ElementOverrides,
) -> Bn254Halo2CurvesG2Element {
    let capability =
        build_bn254_halo2curves_pairing(Bn254Halo2CurvesPairingConstructorParamsOverrides);
    let scalar = build_bn254_halo2curves_scalar(Bn254Halo2CurvesScalarOverrides {
        seed: Some(
            overrides
                .seed
                .unwrap_or(DEFAULT_BN254_HALO2CURVES_G2_ELEMENT_SEED),
        ),
    });
    let generator = capability.g2_generator(GroupConstantParams, GroupConstantPayload);
    capability.g2_mul(
        GroupScalarMulParams,
        GroupScalarMulPayload {
            element: &generator,
            scalar: &scalar,
        },
    )
}
