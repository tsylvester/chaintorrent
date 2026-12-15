//! Reusable `test-support` `Overrides` and `build_bn254_arkworks_*` builders for [`super`].

#![allow(clippy::expect_used)]

use crate::pairing_trait::{
    DecodeScalarParams, DecodeScalarPayload, GroupConstantParams, GroupConstantPayload,
    GroupScalarMulParams, GroupScalarMulPayload, IPairingCapability, SCALAR_CANONICAL_BYTES,
    ScalarZeroPolicy,
};

use super::interface::{
    Bn254ArkworksG1Element, Bn254ArkworksG2Element, Bn254ArkworksPairingCapability,
    Bn254ArkworksPairingCapabilityConstructorParams, Bn254ArkworksScalar,
};

const DEFAULT_BN254_SCALAR_SEED: u64 = 7;
const DEFAULT_BN254_GROUP_ELEMENT_SEED: u64 = 11;

/// Optional field overrides for [`build_bn254_arkworks_pairing_capability_constructor_params`] and [`build_bn254_arkworks_pairing_capability`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Bn254ArkworksPairingCapabilityConstructorParamsOverrides;

/// Builds [`Bn254ArkworksPairingCapabilityConstructorParams`].
#[must_use]
pub const fn build_bn254_arkworks_pairing_capability_constructor_params(
    _overrides: Bn254ArkworksPairingCapabilityConstructorParamsOverrides,
) -> Bn254ArkworksPairingCapabilityConstructorParams {
    Bn254ArkworksPairingCapabilityConstructorParams
}

/// Builds a real validated [`Bn254ArkworksPairingCapability`] via [`Bn254ArkworksPairingCapability::try_new`].
#[must_use]
pub fn build_bn254_arkworks_pairing_capability(
    overrides: Bn254ArkworksPairingCapabilityConstructorParamsOverrides,
) -> Bn254ArkworksPairingCapability {
    Bn254ArkworksPairingCapability::try_new(
        build_bn254_arkworks_pairing_capability_constructor_params(overrides),
    )
    .expect("BN254 arkworks capability declaration and exact-exponent adjustment scalar invariants hold")
}

fn seed_to_be_32(seed: u64) -> [u8; SCALAR_CANONICAL_BYTES] {
    let mut bytes = [0_u8; SCALAR_CANONICAL_BYTES];
    bytes[24..SCALAR_CANONICAL_BYTES].copy_from_slice(&seed.to_be_bytes());
    bytes
}

/// Optional seed override for [`build_bn254_arkworks_scalar`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Bn254ArkworksScalarOverrides {
    /// Optional replacement nonzero `u64` scalar seed (`7` by default).
    pub seed: Option<u64>,
}

/// Builds a deterministic canonical [`Bn254ArkworksScalar`] from an overridable `u64` scalar seed.
#[must_use]
pub fn build_bn254_arkworks_scalar(overrides: Bn254ArkworksScalarOverrides) -> Bn254ArkworksScalar {
    let capability = build_bn254_arkworks_pairing_capability(
        Bn254ArkworksPairingCapabilityConstructorParamsOverrides,
    );
    let bytes = seed_to_be_32(overrides.seed.unwrap_or(DEFAULT_BN254_SCALAR_SEED));
    capability
        .decode_scalar(
            DecodeScalarParams {
                zero_policy: ScalarZeroPolicy::Allow,
            },
            DecodeScalarPayload { bytes: &bytes },
        )
        .expect("u64 big-endian seed bytes lie strictly below BN254 scalar modulus r")
}

/// Optional seed override for [`build_bn254_arkworks_g1_element`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Bn254ArkworksG1ElementOverrides {
    /// Optional replacement nonzero `u64` generator-multiplier seed (`11` by default).
    pub seed: Option<u64>,
}

/// Builds a deterministic prime-subgroup [`Bn254ArkworksG1Element`] (`[seed] G1`) from an overridable `u64` scalar seed.
#[must_use]
pub fn build_bn254_arkworks_g1_element(
    overrides: Bn254ArkworksG1ElementOverrides,
) -> Bn254ArkworksG1Element {
    let capability = build_bn254_arkworks_pairing_capability(
        Bn254ArkworksPairingCapabilityConstructorParamsOverrides,
    );
    let scalar = build_bn254_arkworks_scalar(Bn254ArkworksScalarOverrides {
        seed: Some(overrides.seed.unwrap_or(DEFAULT_BN254_GROUP_ELEMENT_SEED)),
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

/// Optional seed override for [`build_bn254_arkworks_g2_element`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Bn254ArkworksG2ElementOverrides {
    /// Optional replacement nonzero `u64` generator-multiplier seed (`11` by default).
    pub seed: Option<u64>,
}

/// Builds a deterministic prime-subgroup [`Bn254ArkworksG2Element`] (`[seed] G2`) from an overridable `u64` scalar seed.
#[must_use]
pub fn build_bn254_arkworks_g2_element(
    overrides: Bn254ArkworksG2ElementOverrides,
) -> Bn254ArkworksG2Element {
    let capability = build_bn254_arkworks_pairing_capability(
        Bn254ArkworksPairingCapabilityConstructorParamsOverrides,
    );
    let scalar = build_bn254_arkworks_scalar(Bn254ArkworksScalarOverrides {
        seed: Some(overrides.seed.unwrap_or(DEFAULT_BN254_GROUP_ELEMENT_SEED)),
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
