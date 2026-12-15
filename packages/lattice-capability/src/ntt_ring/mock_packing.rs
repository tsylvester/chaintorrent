//! Test-support `Overrides` and `build_*` builders for `BS33` `u64le`, bit-packed, and `SecretWrapper` packing
//! operation types.

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{SecretMaterialKind, SecretWrapper};
use canonical_codec::field_frame::{
    LittleEndianU64Coeffs, LittleEndianU64CoeffsConstructorParamsOverrides,
    build_little_endian_u64_coeffs,
};

use super::interface::{
    CyclotomicDegree, E77_SET1_Q, PrimeRingDescriptor, RING_DEGREE_PRIMARY, RingPolynomial,
    SignedPolynomial,
};
use super::interface_ops::{LatticeRingEngine, LatticeRingEngineConstructorParams};
use super::interface_packing::{
    ILatticeRingCapability, PackBitPackedPolynomialParams, PackBitPackedPolynomialPayload,
    PackBitPackedPolynomialSuccessReturn, PackSecretPolynomialsParams,
    PackSecretPolynomialsPayload, PackSecretPolynomialsSuccessReturn,
    PackSignedBitPackedPolynomialParams, PackSignedBitPackedPolynomialPayload,
    PackSignedBitPackedPolynomialSuccessReturn, PackU64LeCoeffsParams, PackU64LeCoeffsPayload,
    PackU64LeCoeffsSuccessReturn, UnpackBitPackedPolynomialParams,
    UnpackBitPackedPolynomialPayload, UnpackBitPackedPolynomialSuccessReturn,
    UnpackSecretPolynomialsParams, UnpackSecretPolynomialsPayload,
    UnpackSecretPolynomialsSuccessReturn, UnpackSignedBitPackedPolynomialParams,
    UnpackSignedBitPackedPolynomialPayload, UnpackSignedBitPackedPolynomialSuccessReturn,
    UnpackU64LeCoeffsParams, UnpackU64LeCoeffsPayload, UnpackU64LeCoeffsSuccessReturn,
};
use super::mock::{
    PrimeRingDescriptorConstructorParamsOverrides, RingPolynomialConstructorParamsOverrides,
    SignedPolynomialConstructorParamsOverrides, build_prime_ring_descriptor, build_ring_polynomial,
    build_signed_polynomial,
};
pub use super::mock_crt_radix::{
    CheckNormBoundsParamsOverrides, CheckNormBoundsPayloadOverrides,
    CheckNormBoundsSuccessReturnOverrides, PolynomialNormsParamsOverrides,
    PolynomialNormsPayloadOverrides, PolynomialNormsSuccessReturnOverrides,
    VectorNormsParamsOverrides, VectorNormsPayloadOverrides, VectorNormsSuccessReturnOverrides,
    build_check_norm_bounds_params, build_check_norm_bounds_payload,
    build_check_norm_bounds_success_return, build_polynomial_norms_params,
    build_polynomial_norms_payload, build_polynomial_norms_success_return,
    build_vector_norms_params, build_vector_norms_payload, build_vector_norms_success_return,
};

/// Optional overrides for [`build_pack_u64_le_coeffs_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PackU64LeCoeffsParamsOverrides {
    /// Optional replacement `ring`.
    pub ring: Option<PrimeRingDescriptor>,
}

/// Builds [`PackU64LeCoeffsParams`].
pub fn build_pack_u64_le_coeffs_params(
    overrides: PackU64LeCoeffsParamsOverrides,
) -> PackU64LeCoeffsParams {
    PackU64LeCoeffsParams {
        ring: overrides.ring.unwrap_or_else(|| {
            build_prime_ring_descriptor(PrimeRingDescriptorConstructorParamsOverrides::default())
        }),
    }
}

/// Optional overrides for [`build_pack_u64_le_coeffs_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PackU64LeCoeffsPayloadOverrides;

/// Builds [`PackU64LeCoeffsPayload`], taking borrowed `polynomial` ahead of `overrides`.
pub fn build_pack_u64_le_coeffs_payload<'a>(
    polynomial: &'a RingPolynomial,
    _overrides: PackU64LeCoeffsPayloadOverrides,
) -> PackU64LeCoeffsPayload<'a> {
    PackU64LeCoeffsPayload { polynomial }
}

/// Optional overrides for [`build_pack_u64_le_coeffs_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PackU64LeCoeffsSuccessReturnOverrides {
    /// Optional replacement `packed`.
    pub packed: Option<LittleEndianU64Coeffs>,
}

/// Builds [`PackU64LeCoeffsSuccessReturn`] delegating default `LittleEndianU64Coeffs` construction to its owner.
pub fn build_pack_u64_le_coeffs_success_return(
    overrides: PackU64LeCoeffsSuccessReturnOverrides,
) -> PackU64LeCoeffsSuccessReturn {
    PackU64LeCoeffsSuccessReturn {
        packed: overrides.packed.unwrap_or_else(|| {
            let mut raw = Vec::with_capacity(RING_DEGREE_PRIMARY.saturating_mul(8));
            for idx in 0..RING_DEGREE_PRIMARY {
                let coeff = u64::try_from(idx.saturating_add(1))
                    .expect("index fits in u64")
                    .checked_rem(E77_SET1_Q)
                    .unwrap_or(0);
                raw.extend_from_slice(&coeff.to_le_bytes());
            }
            build_little_endian_u64_coeffs(LittleEndianU64CoeffsConstructorParamsOverrides {
                modulus: Some(E77_SET1_Q),
                little_endian_bytes: Some(raw),
            })
        }),
    }
}

/// Optional overrides for [`build_unpack_u64_le_coeffs_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UnpackU64LeCoeffsParamsOverrides {
    /// Optional replacement `ring`.
    pub ring: Option<PrimeRingDescriptor>,
}

/// Builds [`UnpackU64LeCoeffsParams`].
pub fn build_unpack_u64_le_coeffs_params(
    overrides: UnpackU64LeCoeffsParamsOverrides,
) -> UnpackU64LeCoeffsParams {
    UnpackU64LeCoeffsParams {
        ring: overrides.ring.unwrap_or_else(|| {
            build_prime_ring_descriptor(PrimeRingDescriptorConstructorParamsOverrides::default())
        }),
    }
}

/// Optional overrides for [`build_unpack_u64_le_coeffs_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UnpackU64LeCoeffsPayloadOverrides;

/// Builds [`UnpackU64LeCoeffsPayload`], taking borrowed `bytes` ahead of `overrides`.
pub fn build_unpack_u64_le_coeffs_payload<'a>(
    bytes: &'a [u8],
    _overrides: UnpackU64LeCoeffsPayloadOverrides,
) -> UnpackU64LeCoeffsPayload<'a> {
    UnpackU64LeCoeffsPayload { bytes }
}

/// Optional overrides for [`build_unpack_u64_le_coeffs_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UnpackU64LeCoeffsSuccessReturnOverrides {
    /// Optional replacement `polynomial`.
    pub polynomial: Option<RingPolynomial>,
}

/// Builds [`UnpackU64LeCoeffsSuccessReturn`].
pub fn build_unpack_u64_le_coeffs_success_return(
    overrides: UnpackU64LeCoeffsSuccessReturnOverrides,
) -> UnpackU64LeCoeffsSuccessReturn {
    UnpackU64LeCoeffsSuccessReturn {
        polynomial: overrides.polynomial.unwrap_or_else(|| {
            build_ring_polynomial(RingPolynomialConstructorParamsOverrides::default())
        }),
    }
}

/// Optional overrides for [`build_pack_bit_packed_polynomial_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PackBitPackedPolynomialParamsOverrides {
    /// Optional replacement `ring`.
    pub ring: Option<PrimeRingDescriptor>,
    /// Optional replacement `bit_width`.
    pub bit_width: Option<u32>,
}

/// Builds [`PackBitPackedPolynomialParams`].
pub fn build_pack_bit_packed_polynomial_params(
    overrides: PackBitPackedPolynomialParamsOverrides,
) -> PackBitPackedPolynomialParams {
    let ring = overrides.ring.unwrap_or_else(|| {
        build_prime_ring_descriptor(PrimeRingDescriptorConstructorParamsOverrides::default())
    });
    let bit_width = overrides.bit_width.unwrap_or_else(|| ring.modulus_bits());
    PackBitPackedPolynomialParams { ring, bit_width }
}

/// Optional overrides for [`build_pack_bit_packed_polynomial_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PackBitPackedPolynomialPayloadOverrides;

/// Builds [`PackBitPackedPolynomialPayload`], taking borrowed `polynomial` ahead of `overrides`.
pub fn build_pack_bit_packed_polynomial_payload<'a>(
    polynomial: &'a RingPolynomial,
    _overrides: PackBitPackedPolynomialPayloadOverrides,
) -> PackBitPackedPolynomialPayload<'a> {
    PackBitPackedPolynomialPayload { polynomial }
}

/// Optional overrides for [`build_pack_bit_packed_polynomial_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PackBitPackedPolynomialSuccessReturnOverrides {
    /// Optional replacement `bytes`.
    pub bytes: Option<Vec<u8>>,
}

/// Builds [`PackBitPackedPolynomialSuccessReturn`].
pub fn build_pack_bit_packed_polynomial_success_return(
    overrides: PackBitPackedPolynomialSuccessReturnOverrides,
) -> PackBitPackedPolynomialSuccessReturn {
    PackBitPackedPolynomialSuccessReturn {
        bytes: overrides.bytes.unwrap_or_else(|| {
            let poly = build_ring_polynomial(RingPolynomialConstructorParamsOverrides::default());
            let ring = poly.ring().clone();
            let bit_width = ring.modulus_bits();
            LatticeRingEngine::new(LatticeRingEngineConstructorParams)
                .pack_bit_packed_polynomial(
                    PackBitPackedPolynomialParams { ring, bit_width },
                    PackBitPackedPolynomialPayload { polynomial: &poly },
                )
                .expect("default ring polynomial bit-packs cleanly")
                .bytes
        }),
    }
}

/// Optional overrides for [`build_unpack_bit_packed_polynomial_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UnpackBitPackedPolynomialParamsOverrides {
    /// Optional replacement `ring`.
    pub ring: Option<PrimeRingDescriptor>,
    /// Optional replacement `bit_width`.
    pub bit_width: Option<u32>,
}

/// Builds [`UnpackBitPackedPolynomialParams`].
pub fn build_unpack_bit_packed_polynomial_params(
    overrides: UnpackBitPackedPolynomialParamsOverrides,
) -> UnpackBitPackedPolynomialParams {
    let ring = overrides.ring.unwrap_or_else(|| {
        build_prime_ring_descriptor(PrimeRingDescriptorConstructorParamsOverrides::default())
    });
    let bit_width = overrides.bit_width.unwrap_or_else(|| ring.modulus_bits());
    UnpackBitPackedPolynomialParams { ring, bit_width }
}

/// Optional overrides for [`build_unpack_bit_packed_polynomial_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UnpackBitPackedPolynomialPayloadOverrides;

/// Builds [`UnpackBitPackedPolynomialPayload`], taking borrowed `bytes` ahead of `overrides`.
pub fn build_unpack_bit_packed_polynomial_payload<'a>(
    bytes: &'a [u8],
    _overrides: UnpackBitPackedPolynomialPayloadOverrides,
) -> UnpackBitPackedPolynomialPayload<'a> {
    UnpackBitPackedPolynomialPayload { bytes }
}

/// Optional overrides for [`build_unpack_bit_packed_polynomial_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UnpackBitPackedPolynomialSuccessReturnOverrides {
    /// Optional replacement `polynomial`.
    pub polynomial: Option<RingPolynomial>,
}

/// Builds [`UnpackBitPackedPolynomialSuccessReturn`].
pub fn build_unpack_bit_packed_polynomial_success_return(
    overrides: UnpackBitPackedPolynomialSuccessReturnOverrides,
) -> UnpackBitPackedPolynomialSuccessReturn {
    UnpackBitPackedPolynomialSuccessReturn {
        polynomial: overrides.polynomial.unwrap_or_else(|| {
            build_ring_polynomial(RingPolynomialConstructorParamsOverrides::default())
        }),
    }
}

/// Optional overrides for [`build_pack_signed_bit_packed_polynomial_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PackSignedBitPackedPolynomialParamsOverrides {
    /// Optional replacement `degree`.
    pub degree: Option<CyclotomicDegree>,
    /// Optional replacement `coefficient_bound` (`7` by default).
    pub coefficient_bound: Option<u64>,
    /// Optional replacement `bit_width` (`4` by default).
    pub bit_width: Option<u32>,
}

/// Builds [`PackSignedBitPackedPolynomialParams`].
pub fn build_pack_signed_bit_packed_polynomial_params(
    overrides: PackSignedBitPackedPolynomialParamsOverrides,
) -> PackSignedBitPackedPolynomialParams {
    let coefficient_bound = overrides.coefficient_bound.unwrap_or(7);
    let default_bits =
        u64::BITS.saturating_sub(coefficient_bound.saturating_mul(2).leading_zeros());
    PackSignedBitPackedPolynomialParams {
        degree: overrides.degree.unwrap_or(CyclotomicDegree::Primary256),
        coefficient_bound,
        bit_width: overrides.bit_width.unwrap_or(default_bits),
    }
}

/// Optional overrides for [`build_pack_signed_bit_packed_polynomial_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PackSignedBitPackedPolynomialPayloadOverrides;

/// Builds [`PackSignedBitPackedPolynomialPayload`], taking borrowed `polynomial` ahead of `overrides`.
pub fn build_pack_signed_bit_packed_polynomial_payload<'a>(
    polynomial: &'a SignedPolynomial,
    _overrides: PackSignedBitPackedPolynomialPayloadOverrides,
) -> PackSignedBitPackedPolynomialPayload<'a> {
    PackSignedBitPackedPolynomialPayload { polynomial }
}

/// Optional overrides for [`build_pack_signed_bit_packed_polynomial_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PackSignedBitPackedPolynomialSuccessReturnOverrides {
    /// Optional replacement `bytes`.
    pub bytes: Option<Vec<u8>>,
}

/// Builds [`PackSignedBitPackedPolynomialSuccessReturn`].
pub fn build_pack_signed_bit_packed_polynomial_success_return(
    overrides: PackSignedBitPackedPolynomialSuccessReturnOverrides,
) -> PackSignedBitPackedPolynomialSuccessReturn {
    PackSignedBitPackedPolynomialSuccessReturn {
        bytes: overrides.bytes.unwrap_or_else(|| {
            let poly =
                build_signed_polynomial(SignedPolynomialConstructorParamsOverrides::default());
            LatticeRingEngine::new(LatticeRingEngineConstructorParams)
                .pack_signed_bit_packed_polynomial(
                    build_pack_signed_bit_packed_polynomial_params(
                        PackSignedBitPackedPolynomialParamsOverrides::default(),
                    ),
                    PackSignedBitPackedPolynomialPayload { polynomial: &poly },
                )
                .expect("default signed polynomial bit-packs cleanly")
                .bytes
        }),
    }
}

/// Optional overrides for [`build_unpack_signed_bit_packed_polynomial_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct UnpackSignedBitPackedPolynomialParamsOverrides {
    /// Optional replacement `degree`.
    pub degree: Option<CyclotomicDegree>,
    /// Optional replacement `coefficient_bound`.
    pub coefficient_bound: Option<u64>,
    /// Optional replacement `bit_width`.
    pub bit_width: Option<u32>,
}

/// Builds [`UnpackSignedBitPackedPolynomialParams`].
pub fn build_unpack_signed_bit_packed_polynomial_params(
    overrides: UnpackSignedBitPackedPolynomialParamsOverrides,
) -> UnpackSignedBitPackedPolynomialParams {
    let coefficient_bound = overrides.coefficient_bound.unwrap_or(7);
    let default_bits =
        u64::BITS.saturating_sub(coefficient_bound.saturating_mul(2).leading_zeros());
    UnpackSignedBitPackedPolynomialParams {
        degree: overrides.degree.unwrap_or(CyclotomicDegree::Primary256),
        coefficient_bound,
        bit_width: overrides.bit_width.unwrap_or(default_bits),
    }
}

/// Optional overrides for [`build_unpack_signed_bit_packed_polynomial_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UnpackSignedBitPackedPolynomialPayloadOverrides;

/// Builds [`UnpackSignedBitPackedPolynomialPayload`], taking borrowed `bytes` ahead of `overrides`.
pub fn build_unpack_signed_bit_packed_polynomial_payload<'a>(
    bytes: &'a [u8],
    _overrides: UnpackSignedBitPackedPolynomialPayloadOverrides,
) -> UnpackSignedBitPackedPolynomialPayload<'a> {
    UnpackSignedBitPackedPolynomialPayload { bytes }
}

/// Optional overrides for [`build_unpack_signed_bit_packed_polynomial_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UnpackSignedBitPackedPolynomialSuccessReturnOverrides {
    /// Optional replacement `polynomial`.
    pub polynomial: Option<SignedPolynomial>,
}

/// Builds [`UnpackSignedBitPackedPolynomialSuccessReturn`].
pub fn build_unpack_signed_bit_packed_polynomial_success_return(
    overrides: UnpackSignedBitPackedPolynomialSuccessReturnOverrides,
) -> UnpackSignedBitPackedPolynomialSuccessReturn {
    UnpackSignedBitPackedPolynomialSuccessReturn {
        polynomial: overrides.polynomial.unwrap_or_else(|| {
            build_signed_polynomial(SignedPolynomialConstructorParamsOverrides::default())
        }),
    }
}

/// Optional overrides for [`build_pack_secret_polynomials_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PackSecretPolynomialsParamsOverrides {
    /// Optional replacement `degree`.
    pub degree: Option<CyclotomicDegree>,
    /// Optional replacement `coefficient_bound` (`7` by default).
    pub coefficient_bound: Option<u64>,
    /// Optional replacement `material_kind` (`ProtocolWitness` by default).
    pub material_kind: Option<SecretMaterialKind>,
}

/// Builds [`PackSecretPolynomialsParams`].
pub fn build_pack_secret_polynomials_params(
    overrides: PackSecretPolynomialsParamsOverrides,
) -> PackSecretPolynomialsParams {
    PackSecretPolynomialsParams {
        degree: overrides.degree.unwrap_or(CyclotomicDegree::Primary256),
        coefficient_bound: overrides.coefficient_bound.unwrap_or(7),
        material_kind: overrides
            .material_kind
            .unwrap_or(SecretMaterialKind::ProtocolWitness),
    }
}

/// Optional overrides for [`build_pack_secret_polynomials_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PackSecretPolynomialsPayloadOverrides;

/// Builds [`PackSecretPolynomialsPayload`], taking borrowed `polynomials` ahead of `overrides`.
pub fn build_pack_secret_polynomials_payload<'a>(
    polynomials: &'a [SignedPolynomial],
    _overrides: PackSecretPolynomialsPayloadOverrides,
) -> PackSecretPolynomialsPayload<'a> {
    PackSecretPolynomialsPayload { polynomials }
}

/// Optional overrides for [`build_pack_secret_polynomials_success_return`].
#[derive(Clone, Default, PartialEq, Eq)]
pub struct PackSecretPolynomialsSuccessReturnOverrides {
    /// Optional replacement `secret_wrapper`.
    pub secret_wrapper: Option<SecretWrapper>,
}

/// Builds [`PackSecretPolynomialsSuccessReturn`].
pub fn build_pack_secret_polynomials_success_return(
    overrides: PackSecretPolynomialsSuccessReturnOverrides,
) -> PackSecretPolynomialsSuccessReturn {
    PackSecretPolynomialsSuccessReturn {
        secret_wrapper: overrides.secret_wrapper.unwrap_or_else(|| {
            let poly =
                build_signed_polynomial(SignedPolynomialConstructorParamsOverrides::default());
            let vec_polys = [poly];
            LatticeRingEngine::new(LatticeRingEngineConstructorParams)
                .pack_secret_polynomials(
                    build_pack_secret_polynomials_params(
                        PackSecretPolynomialsParamsOverrides::default(),
                    ),
                    PackSecretPolynomialsPayload {
                        polynomials: &vec_polys,
                    },
                )
                .expect("default secret polynomial vector packs into SecretWrapper")
                .secret_wrapper
        }),
    }
}

/// Optional overrides for [`build_unpack_secret_polynomials_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct UnpackSecretPolynomialsParamsOverrides {
    /// Optional replacement `degree`.
    pub degree: Option<CyclotomicDegree>,
    /// Optional replacement `polynomial_count` (`1` by default).
    pub polynomial_count: Option<usize>,
    /// Optional replacement `coefficient_bound` (`7` by default).
    pub coefficient_bound: Option<u64>,
    /// Optional replacement `expected_material_kind` (`ProtocolWitness` by default).
    pub expected_material_kind: Option<SecretMaterialKind>,
}

/// Builds [`UnpackSecretPolynomialsParams`].
pub fn build_unpack_secret_polynomials_params(
    overrides: UnpackSecretPolynomialsParamsOverrides,
) -> UnpackSecretPolynomialsParams {
    UnpackSecretPolynomialsParams {
        degree: overrides.degree.unwrap_or(CyclotomicDegree::Primary256),
        polynomial_count: overrides.polynomial_count.unwrap_or(1),
        coefficient_bound: overrides.coefficient_bound.unwrap_or(7),
        expected_material_kind: overrides
            .expected_material_kind
            .unwrap_or(SecretMaterialKind::ProtocolWitness),
    }
}

/// Optional overrides for [`build_unpack_secret_polynomials_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UnpackSecretPolynomialsPayloadOverrides;

/// Builds [`UnpackSecretPolynomialsPayload`], taking borrowed `secret_wrapper` ahead of `overrides`.
pub fn build_unpack_secret_polynomials_payload<'a>(
    secret_wrapper: &'a SecretWrapper,
    _overrides: UnpackSecretPolynomialsPayloadOverrides,
) -> UnpackSecretPolynomialsPayload<'a> {
    UnpackSecretPolynomialsPayload { secret_wrapper }
}

/// Optional overrides for [`build_unpack_secret_polynomials_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UnpackSecretPolynomialsSuccessReturnOverrides {
    /// Optional replacement `polynomials`.
    pub polynomials: Option<Vec<SignedPolynomial>>,
}

/// Builds [`UnpackSecretPolynomialsSuccessReturn`].
pub fn build_unpack_secret_polynomials_success_return(
    overrides: UnpackSecretPolynomialsSuccessReturnOverrides,
) -> UnpackSecretPolynomialsSuccessReturn {
    UnpackSecretPolynomialsSuccessReturn {
        polynomials: overrides.polynomials.unwrap_or_else(|| {
            vec![build_signed_polynomial(
                SignedPolynomialConstructorParamsOverrides::default(),
            )]
        }),
    }
}
