//! Reusable `test-support` builders for source-group, pairing-product, and generic [`IPairingCapability`] element types.

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;

use super::interface::{
    IdentityPointPolicy, PairingCurveIdentifier, SCALAR_CANONICAL_BYTES, ScalarZeroPolicy,
    SourceGroupEncodingFormat,
};
use super::interface_capability::{
    CheckSubgroupParams, CheckSubgroupSuccessReturn, DecodePointParams, DecodeScalarParams,
    DecodeScalarPayload, EncodePairingProductParams, EncodePointParams, EncodedPoint,
    EncodedPointPayload, GroupBinaryParams, GroupBinaryPayload, GroupConstantParams,
    GroupConstantPayload, GroupInspectParams, GroupInspectPayload, GroupMsmParams, GroupMsmPayload,
    GroupScalarMulParams, GroupScalarMulPayload, GroupUnaryParams, GroupUnaryPayload,
    IPairingCapability, MsmTerm, PairingProductParams, PairingProductPayload, PairingTerm,
};

const DEFAULT_COMPRESSED_G1_IDENTITY_BN254: [u8; SCALAR_CANONICAL_BYTES] = [
    0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0,
];
const DEFAULT_SCALAR_BUILDER_SEED: u64 = 7;
const DEFAULT_GROUP_ELEMENT_BUILDER_SEED: u64 = 11;

/// Optional field overrides for [`build_group_constant_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct GroupConstantParamsOverrides;

/// Builds [`GroupConstantParams`].
#[must_use]
pub const fn build_group_constant_params(
    _overrides: GroupConstantParamsOverrides,
) -> GroupConstantParams {
    GroupConstantParams
}

/// Optional field overrides for [`build_group_constant_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct GroupConstantPayloadOverrides;

/// Builds [`GroupConstantPayload`].
#[must_use]
pub const fn build_group_constant_payload(
    _overrides: GroupConstantPayloadOverrides,
) -> GroupConstantPayload {
    GroupConstantPayload
}

/// Optional field overrides for [`build_group_inspect_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct GroupInspectParamsOverrides;

/// Builds [`GroupInspectParams`].
#[must_use]
pub const fn build_group_inspect_params(
    _overrides: GroupInspectParamsOverrides,
) -> GroupInspectParams {
    GroupInspectParams
}

/// Optional field overrides for [`build_group_inspect_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct GroupInspectPayloadOverrides;

/// Builds [`GroupInspectPayload`] over a handed `element` borrow.
#[must_use]
pub const fn build_group_inspect_payload<'a, G>(
    element: &'a G,
    _overrides: GroupInspectPayloadOverrides,
) -> GroupInspectPayload<'a, G> {
    GroupInspectPayload { element }
}

/// Optional field overrides for [`build_group_unary_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct GroupUnaryParamsOverrides;

/// Builds [`GroupUnaryParams`].
#[must_use]
pub const fn build_group_unary_params(_overrides: GroupUnaryParamsOverrides) -> GroupUnaryParams {
    GroupUnaryParams
}

/// Optional field overrides for [`build_group_unary_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct GroupUnaryPayloadOverrides;

/// Builds [`GroupUnaryPayload`] over a handed `element` borrow.
#[must_use]
pub const fn build_group_unary_payload<'a, G>(
    element: &'a G,
    _overrides: GroupUnaryPayloadOverrides,
) -> GroupUnaryPayload<'a, G> {
    GroupUnaryPayload { element }
}

/// Optional field overrides for [`build_group_binary_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct GroupBinaryParamsOverrides;

/// Builds [`GroupBinaryParams`].
#[must_use]
pub const fn build_group_binary_params(
    _overrides: GroupBinaryParamsOverrides,
) -> GroupBinaryParams {
    GroupBinaryParams
}

/// Optional field overrides for [`build_group_binary_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct GroupBinaryPayloadOverrides;

/// Builds [`GroupBinaryPayload`] over handed `lhs` and `rhs` borrows.
#[must_use]
pub const fn build_group_binary_payload<'a, G>(
    lhs: &'a G,
    rhs: &'a G,
    _overrides: GroupBinaryPayloadOverrides,
) -> GroupBinaryPayload<'a, G> {
    GroupBinaryPayload { lhs, rhs }
}

/// Optional field overrides for [`build_group_scalar_mul_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct GroupScalarMulParamsOverrides;

/// Builds [`GroupScalarMulParams`].
#[must_use]
pub const fn build_group_scalar_mul_params(
    _overrides: GroupScalarMulParamsOverrides,
) -> GroupScalarMulParams {
    GroupScalarMulParams
}

/// Optional field overrides for [`build_group_scalar_mul_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct GroupScalarMulPayloadOverrides;

/// Builds [`GroupScalarMulPayload`] over handed `element` and `scalar` borrows.
#[must_use]
pub const fn build_group_scalar_mul_payload<'a, G, S>(
    element: &'a G,
    scalar: &'a S,
    _overrides: GroupScalarMulPayloadOverrides,
) -> GroupScalarMulPayload<'a, G, S> {
    GroupScalarMulPayload { element, scalar }
}

/// Optional field overrides for [`build_group_msm_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct GroupMsmParamsOverrides;

/// Builds [`GroupMsmParams`].
#[must_use]
pub const fn build_group_msm_params(_overrides: GroupMsmParamsOverrides) -> GroupMsmParams {
    GroupMsmParams
}

/// Generic overrides for [`MsmTerm`] implementing [`Default`] without `Default` bounds on `G` or `S`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MsmTermOverrides<G, S> {
    /// Optional replacement base element.
    pub base: Option<G>,
    /// Optional replacement scalar multiplier.
    pub scalar: Option<S>,
}

impl<G, S> Default for MsmTermOverrides<G, S> {
    fn default() -> Self {
        Self {
            base: None,
            scalar: None,
        }
    }
}

/// Builds a deterministic `G1` [`MsmTerm`] over `capability`.
#[must_use]
pub fn build_g1_msm_term<P: IPairingCapability>(
    capability: &P,
    overrides: MsmTermOverrides<P::G1Element, P::Scalar>,
) -> MsmTerm<P::G1Element, P::Scalar> {
    MsmTerm {
        base: overrides.base.unwrap_or_else(|| {
            build_g1_element(capability, GroupElementBuilderOverrides::default())
        }),
        scalar: overrides.scalar.unwrap_or_else(|| {
            build_pairing_scalar(capability, PairingScalarBuilderOverrides::default())
        }),
    }
}

/// Builds a deterministic `G2` [`MsmTerm`] over `capability`.
#[must_use]
pub fn build_g2_msm_term<P: IPairingCapability>(
    capability: &P,
    overrides: MsmTermOverrides<P::G2Element, P::Scalar>,
) -> MsmTerm<P::G2Element, P::Scalar> {
    MsmTerm {
        base: overrides.base.unwrap_or_else(|| {
            build_g2_element(capability, GroupElementBuilderOverrides::default())
        }),
        scalar: overrides.scalar.unwrap_or_else(|| {
            build_pairing_scalar(capability, PairingScalarBuilderOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_group_msm_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct GroupMsmPayloadOverrides;

/// Builds [`GroupMsmPayload`] over a handed `terms` slice.
#[must_use]
pub const fn build_group_msm_payload<'a, G, S>(
    terms: &'a [MsmTerm<G, S>],
    _overrides: GroupMsmPayloadOverrides,
) -> GroupMsmPayload<'a, G, S> {
    GroupMsmPayload { terms }
}

/// Optional field overrides for [`build_check_subgroup_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CheckSubgroupParamsOverrides {
    /// Optional replacement [`SourceGroupEncodingFormat`].
    pub format: Option<SourceGroupEncodingFormat>,
}

/// Builds [`CheckSubgroupParams`] (`SourceGroupEncodingFormat::EvmPrecompile` by default).
#[must_use]
pub fn build_check_subgroup_params(overrides: CheckSubgroupParamsOverrides) -> CheckSubgroupParams {
    CheckSubgroupParams {
        format: overrides
            .format
            .unwrap_or(SourceGroupEncodingFormat::EvmPrecompile),
    }
}

/// Optional field overrides for [`build_encoded_point_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct EncodedPointPayloadOverrides<'a> {
    /// Optional replacement encoded point byte slice.
    pub bytes: Option<&'a [u8]>,
}

/// Builds [`EncodedPointPayload`] defaulting to `BN254` compressed `G1` identity bytes (`[0x80, 0, ..]`).
#[must_use]
pub fn build_encoded_point_payload<'a>(
    overrides: EncodedPointPayloadOverrides<'a>,
) -> EncodedPointPayload<'a> {
    EncodedPointPayload {
        bytes: overrides
            .bytes
            .unwrap_or(&DEFAULT_COMPRESSED_G1_IDENTITY_BN254),
    }
}

/// Optional field overrides for [`build_check_subgroup_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CheckSubgroupSuccessReturnOverrides {
    /// Optional replacement `in_prime_subgroup` classification.
    pub in_prime_subgroup: Option<bool>,
}

/// Builds [`CheckSubgroupSuccessReturn`] (`in_prime_subgroup: true` by default).
#[must_use]
pub fn build_check_subgroup_success_return(
    overrides: CheckSubgroupSuccessReturnOverrides,
) -> CheckSubgroupSuccessReturn {
    CheckSubgroupSuccessReturn {
        in_prime_subgroup: overrides.in_prime_subgroup.unwrap_or(true),
    }
}

/// Optional field overrides for [`build_decode_point_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DecodePointParamsOverrides {
    /// Optional replacement [`SourceGroupEncodingFormat`].
    pub format: Option<SourceGroupEncodingFormat>,
    /// Optional replacement [`IdentityPointPolicy`].
    pub identity_policy: Option<IdentityPointPolicy>,
}

/// Builds [`DecodePointParams`] (`EvmPrecompile` and `IdentityPointPolicy::Allow` by default).
#[must_use]
pub fn build_decode_point_params(overrides: DecodePointParamsOverrides) -> DecodePointParams {
    DecodePointParams {
        format: overrides
            .format
            .unwrap_or(SourceGroupEncodingFormat::EvmPrecompile),
        identity_policy: overrides
            .identity_policy
            .unwrap_or(IdentityPointPolicy::Allow),
    }
}

/// Optional field overrides for [`build_encode_point_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct EncodePointParamsOverrides {
    /// Optional replacement [`SourceGroupEncodingFormat`].
    pub format: Option<SourceGroupEncodingFormat>,
}

/// Builds [`EncodePointParams`] (`SourceGroupEncodingFormat::EvmPrecompile` by default).
#[must_use]
pub fn build_encode_point_params(overrides: EncodePointParamsOverrides) -> EncodePointParams {
    EncodePointParams {
        format: overrides
            .format
            .unwrap_or(SourceGroupEncodingFormat::EvmPrecompile),
    }
}

/// Optional field overrides for [`build_encoded_point`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct EncodedPointOverrides {
    /// Optional replacement encoded point vector.
    pub bytes: Option<Vec<u8>>,
}

/// Builds [`EncodedPoint`] defaulting to `BN254` compressed `G1` identity bytes (`[0x80, 0, ..]`).
#[must_use]
pub fn build_encoded_point(overrides: EncodedPointOverrides) -> EncodedPoint {
    EncodedPoint {
        bytes: overrides
            .bytes
            .unwrap_or_else(|| DEFAULT_COMPRESSED_G1_IDENTITY_BN254.to_vec()),
    }
}

/// Optional field overrides for [`build_pairing_product_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PairingProductParamsOverrides;

/// Builds [`PairingProductParams`].
#[must_use]
pub const fn build_pairing_product_params(
    _overrides: PairingProductParamsOverrides,
) -> PairingProductParams {
    PairingProductParams
}

/// Generic overrides for [`PairingTerm`] implementing [`Default`] without `Default` bounds on `G1` or `G2`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PairingTermOverrides<G1, G2> {
    /// Optional replacement `G1` element.
    pub g1: Option<G1>,
    /// Optional replacement `G2` element.
    pub g2: Option<G2>,
}

impl<G1, G2> Default for PairingTermOverrides<G1, G2> {
    fn default() -> Self {
        Self { g1: None, g2: None }
    }
}

/// Builds a deterministic [`PairingTerm`] over `capability`.
#[must_use]
pub fn build_pairing_term<P: IPairingCapability>(
    capability: &P,
    overrides: PairingTermOverrides<P::G1Element, P::G2Element>,
) -> PairingTerm<P::G1Element, P::G2Element> {
    PairingTerm {
        g1: overrides.g1.unwrap_or_else(|| {
            build_g1_element(capability, GroupElementBuilderOverrides::default())
        }),
        g2: overrides.g2.unwrap_or_else(|| {
            build_g2_element(capability, GroupElementBuilderOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_pairing_product_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PairingProductPayloadOverrides;

/// Builds [`PairingProductPayload`] over a handed `terms` slice.
#[must_use]
pub const fn build_pairing_product_payload<'a, G1, G2>(
    terms: &'a [PairingTerm<G1, G2>],
    _overrides: PairingProductPayloadOverrides,
) -> PairingProductPayload<'a, G1, G2> {
    PairingProductPayload { terms }
}

/// Optional field overrides for [`build_encode_pairing_product_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct EncodePairingProductParamsOverrides {
    /// Optional replacement [`SecretFormDescriptor`].
    pub form_descriptor: Option<SecretFormDescriptor>,
}

/// Builds [`EncodePairingProductParams`] defaulting to `BN254` `EphemeralPairingSecret { declared_byte_length: 384 }`.
#[must_use]
pub fn build_encode_pairing_product_params(
    overrides: EncodePairingProductParamsOverrides,
) -> EncodePairingProductParams {
    EncodePairingProductParams {
        form_descriptor: overrides
            .form_descriptor
            .unwrap_or_else(|| PairingCurveIdentifier::Bn254.ephemeral_target_group_secret_form()),
    }
}

/// Seed override for [`build_pairing_scalar`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PairingScalarBuilderOverrides {
    /// Optional replacement `u64` scalar seed index (`7` by default).
    pub seed: Option<u64>,
}

/// Seed override for [`build_g1_element`] and [`build_g2_element`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct GroupElementBuilderOverrides {
    /// Optional replacement `u64` generator-multiplier seed index (`11` by default).
    pub seed: Option<u64>,
}

/// Encodes `seed` into the low `8` bytes of a `32`-byte big-endian buffer (`< 2^64 < r`).
pub(super) fn scalar_seed_be_bytes(seed: u64) -> [u8; SCALAR_CANONICAL_BYTES] {
    let mut bytes = [0_u8; SCALAR_CANONICAL_BYTES];
    bytes[24..SCALAR_CANONICAL_BYTES].copy_from_slice(&seed.to_be_bytes());
    bytes
}

/// Builds a deterministic canonical `P::Scalar` over `capability` without requiring `Default` on `P::Scalar`.
#[must_use]
pub fn build_pairing_scalar<P: IPairingCapability>(
    capability: &P,
    overrides: PairingScalarBuilderOverrides,
) -> P::Scalar {
    let seed = overrides.seed.unwrap_or(DEFAULT_SCALAR_BUILDER_SEED);
    let seed_bytes = scalar_seed_be_bytes(seed);
    capability
        .decode_scalar(
            DecodeScalarParams {
                zero_policy: ScalarZeroPolicy::Allow,
            },
            DecodeScalarPayload { bytes: &seed_bytes },
        )
        .expect("u64 big-endian seed bytes lie strictly below every 254-bit or 255-bit pairing scalar modulus")
}

/// Builds a deterministic prime-subgroup `P::G1Element` (`[seed] G1`) over `capability` without requiring `Default` on `P::G1Element`.
#[must_use]
pub fn build_g1_element<P: IPairingCapability>(
    capability: &P,
    overrides: GroupElementBuilderOverrides,
) -> P::G1Element {
    let scalar = build_pairing_scalar(
        capability,
        PairingScalarBuilderOverrides {
            seed: Some(overrides.seed.unwrap_or(DEFAULT_GROUP_ELEMENT_BUILDER_SEED)),
        },
    );
    let generator = capability.g1_generator(GroupConstantParams, GroupConstantPayload);
    capability.g1_mul(
        GroupScalarMulParams,
        GroupScalarMulPayload {
            element: &generator,
            scalar: &scalar,
        },
    )
}

/// Builds a deterministic prime-subgroup `P::G2Element` (`[seed] G2`) over `capability` without requiring `Default` on `P::G2Element`.
#[must_use]
pub fn build_g2_element<P: IPairingCapability>(
    capability: &P,
    overrides: GroupElementBuilderOverrides,
) -> P::G2Element {
    let scalar = build_pairing_scalar(
        capability,
        PairingScalarBuilderOverrides {
            seed: Some(overrides.seed.unwrap_or(DEFAULT_GROUP_ELEMENT_BUILDER_SEED)),
        },
    );
    let generator = capability.g2_generator(GroupConstantParams, GroupConstantPayload);
    capability.g2_mul(
        GroupScalarMulParams,
        GroupScalarMulPayload {
            element: &generator,
            scalar: &scalar,
        },
    )
}
