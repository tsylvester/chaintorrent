//! Exact integer `‖·‖_∞` and `‖·‖_2^2` norms, canonical `BS33` `LittleEndianU64Coeffs` packing/unpacking,
//! and exact-byte-aligned unsigned and signed bit-packing for [`super::LatticeRingEngine`].

use canonical_codec::field_frame::{
    LittleEndianU64Coeffs, LittleEndianU64CoeffsConstructorParams, MERKLE_U64LE_BYTES,
};
use zeroize::Zeroize;

use super::descriptors::low_u64;
use super::interface::{
    CyclotomicDegree, LatticeRingError, MAX_MODULE_DIMENSION, MAX_SECRET_PACKED_BOUND,
    MAX_SIGNED_BIT_PACK_WIDTH, MAX_UNSIGNED_BIT_PACK_WIDTH, RingPolynomial,
    RingPolynomialConstructorParams, SignedPolynomial, SignedPolynomialConstructorParams,
};
use super::interface_ops::LatticeRingEngine;
use super::interface_packing::{
    CheckNormBoundsParams, CheckNormBoundsPayload, CheckNormBoundsReturn,
    CheckNormBoundsSuccessReturn, PackBitPackedPolynomialParams, PackBitPackedPolynomialPayload,
    PackBitPackedPolynomialReturn, PackBitPackedPolynomialSuccessReturn,
    PackSignedBitPackedPolynomialParams, PackSignedBitPackedPolynomialPayload,
    PackSignedBitPackedPolynomialReturn, PackSignedBitPackedPolynomialSuccessReturn,
    PackU64LeCoeffsParams, PackU64LeCoeffsPayload, PackU64LeCoeffsReturn,
    PackU64LeCoeffsSuccessReturn, PolynomialNormsParams, PolynomialNormsPayload,
    PolynomialNormsReturn, PolynomialNormsSuccessReturn, UnpackBitPackedPolynomialParams,
    UnpackBitPackedPolynomialPayload, UnpackBitPackedPolynomialReturn,
    UnpackBitPackedPolynomialSuccessReturn, UnpackSignedBitPackedPolynomialParams,
    UnpackSignedBitPackedPolynomialPayload, UnpackSignedBitPackedPolynomialReturn,
    UnpackSignedBitPackedPolynomialSuccessReturn, UnpackU64LeCoeffsParams,
    UnpackU64LeCoeffsPayload, UnpackU64LeCoeffsReturn, UnpackU64LeCoeffsSuccessReturn,
    VectorNormsParams, VectorNormsPayload, VectorNormsReturn, VectorNormsSuccessReturn,
};
use super::ring_ops::{check_degree_match, check_ring_match};

pub(super) fn exact_packed_byte_len(degree: CyclotomicDegree, bit_width: u32) -> usize {
    let bytes_per_bit = degree.degree().wrapping_shr(3);
    let width_usize = usize::try_from(bit_width).unwrap_or(0);
    bytes_per_bit.saturating_mul(width_usize)
}

pub(super) const fn required_signed_bit_width(coefficient_bound: u64) -> u32 {
    let two_bound = coefficient_bound.saturating_mul(2);
    u64::BITS.saturating_sub(two_bound.leading_zeros())
}

/// Packs exact-byte-aligned ascending little-endian `bit_width`-bit unsigned fields (`1 <= bit_width <= 63`).
pub(super) fn pack_bitfields_into(values: &[u64], bit_width: u32, out: &mut Vec<u8>) {
    let mask: u128 = 1_u128.wrapping_shl(bit_width).saturating_sub(1);
    let mut acc: u128 = 0;
    let mut acc_bits: u32 = 0;
    for &val in values {
        let masked = u128::from(val) & mask;
        acc |= masked.wrapping_shl(acc_bits);
        acc_bits = acc_bits.saturating_add(bit_width);
        while acc_bits >= 8 {
            let low_byte = u8::try_from(acc & 0xFF).unwrap_or(0);
            out.push(low_byte);
            acc = acc.wrapping_shr(8);
            acc_bits = acc_bits.saturating_sub(8);
        }
    }
}

/// Unpacks `count` ascending little-endian `bit_width`-bit unsigned fields (`1 <= bit_width <= 63`) from `bytes`.
pub(super) fn unpack_bitfields(bytes: &[u8], count: usize, bit_width: u32) -> Vec<u64> {
    let mask: u128 = 1_u128.wrapping_shl(bit_width).saturating_sub(1);
    let mut out = Vec::with_capacity(count);
    let mut acc: u128 = 0;
    let mut acc_bits: u32 = 0;
    let mut byte_iter = bytes.iter();
    while out.len() < count {
        while acc_bits < bit_width {
            let next_byte = u128::from(byte_iter.next().copied().unwrap_or(0));
            acc |= next_byte.wrapping_shl(acc_bits);
            acc_bits = acc_bits.saturating_add(8);
        }
        out.push(low_u64(acc & mask));
        acc = acc.wrapping_shr(bit_width);
        acc_bits = acc_bits.saturating_sub(bit_width);
    }
    out
}

impl LatticeRingEngine {
    pub(super) fn polynomial_norms_impl(
        params: PolynomialNormsParams,
        payload: PolynomialNormsPayload<'_>,
    ) -> PolynomialNormsReturn {
        check_degree_match(params.degree, payload.polynomial.degree())?;
        let mut linf_norm: u64 = 0;
        let mut l2_norm_squared: u128 = 0;
        for (coefficient_index, &coeff) in payload.polynomial.coefficients().iter().enumerate() {
            let abs_val = coeff.unsigned_abs();
            if abs_val > linf_norm {
                linf_norm = abs_val;
            }
            let abs_u128 = u128::from(abs_val);
            let sq =
                abs_u128
                    .checked_mul(abs_u128)
                    .ok_or(LatticeRingError::NormSquaredOverflow {
                        polynomial_index: 0,
                        coefficient_index,
                    })?;
            l2_norm_squared =
                l2_norm_squared
                    .checked_add(sq)
                    .ok_or(LatticeRingError::NormSquaredOverflow {
                        polynomial_index: 0,
                        coefficient_index,
                    })?;
        }
        Ok(PolynomialNormsSuccessReturn {
            linf_norm,
            l2_norm_squared,
        })
    }

    pub(super) fn vector_norms_impl(
        params: VectorNormsParams,
        payload: VectorNormsPayload<'_>,
    ) -> VectorNormsReturn {
        let actual_dimension = payload.polynomials.len();
        if actual_dimension == 0 || actual_dimension > MAX_MODULE_DIMENSION {
            return Err(LatticeRingError::ModuleDimensionOutOfBounds {
                min_dimension: 1,
                max_dimension: MAX_MODULE_DIMENSION,
                actual_dimension,
            });
        }
        for poly in payload.polynomials {
            check_degree_match(params.degree, poly.degree())?;
        }

        let mut linf_norm: u64 = 0;
        let mut l2_norm_squared: u128 = 0;
        for (polynomial_index, poly) in payload.polynomials.iter().enumerate() {
            for (coefficient_index, &coeff) in poly.coefficients().iter().enumerate() {
                let abs_val = coeff.unsigned_abs();
                if abs_val > linf_norm {
                    linf_norm = abs_val;
                }
                let abs_u128 = u128::from(abs_val);
                let sq = abs_u128.checked_mul(abs_u128).ok_or(
                    LatticeRingError::NormSquaredOverflow {
                        polynomial_index,
                        coefficient_index,
                    },
                )?;
                l2_norm_squared = l2_norm_squared.checked_add(sq).ok_or(
                    LatticeRingError::NormSquaredOverflow {
                        polynomial_index,
                        coefficient_index,
                    },
                )?;
            }
        }
        Ok(VectorNormsSuccessReturn {
            linf_norm,
            l2_norm_squared,
        })
    }

    pub(super) fn check_norm_bounds_impl(
        params: CheckNormBoundsParams,
        payload: CheckNormBoundsPayload<'_>,
    ) -> CheckNormBoundsReturn {
        let norms = Self::vector_norms_impl(
            VectorNormsParams {
                degree: params.degree,
            },
            VectorNormsPayload {
                polynomials: payload.polynomials,
            },
        )?;
        if norms.linf_norm > params.max_linf || norms.l2_norm_squared > params.max_l2_squared {
            return Err(LatticeRingError::NormBoundExceeded {
                actual_linf: norms.linf_norm,
                max_linf: params.max_linf,
                actual_l2_squared: norms.l2_norm_squared,
                max_l2_squared: params.max_l2_squared,
            });
        }
        Ok(CheckNormBoundsSuccessReturn {
            linf_norm: norms.linf_norm,
            l2_norm_squared: norms.l2_norm_squared,
        })
    }

    pub(super) fn pack_u64le_coeffs_impl(
        params: PackU64LeCoeffsParams,
        payload: PackU64LeCoeffsPayload<'_>,
    ) -> PackU64LeCoeffsReturn {
        check_ring_match(&params.ring, payload.polynomial.ring())?;
        let d = params.ring.degree().degree();
        let mut little_endian_bytes = Vec::with_capacity(d.saturating_mul(MERKLE_U64LE_BYTES));
        for &coeff in payload.polynomial.coefficients() {
            little_endian_bytes.extend_from_slice(&coeff.to_le_bytes());
        }
        let packed = LittleEndianU64Coeffs::try_new(LittleEndianU64CoeffsConstructorParams {
            modulus: params.ring.modulus(),
            little_endian_bytes,
        })
        .map_err(LatticeRingError::EndianBoundary)?;
        Ok(PackU64LeCoeffsSuccessReturn { packed })
    }

    pub(super) fn unpack_u64le_coeffs_impl(
        params: UnpackU64LeCoeffsParams,
        payload: UnpackU64LeCoeffsPayload<'_>,
    ) -> UnpackU64LeCoeffsReturn {
        let packed = LittleEndianU64Coeffs::try_new(LittleEndianU64CoeffsConstructorParams {
            modulus: params.ring.modulus(),
            little_endian_bytes: payload.bytes.to_vec(),
        })
        .map_err(LatticeRingError::EndianBoundary)?;
        let expected_count = params.ring.degree().degree();
        let actual_count = packed.coefficients().len();
        if actual_count != expected_count {
            return Err(LatticeRingError::CoefficientCountMismatch {
                expected_count,
                actual_count,
            });
        }
        let polynomial = RingPolynomial::try_new(RingPolynomialConstructorParams {
            ring: params.ring,
            coefficients: packed.coefficients().to_vec(),
        })?;
        Ok(UnpackU64LeCoeffsSuccessReturn { polynomial })
    }

    pub(super) fn pack_bit_packed_polynomial_impl(
        params: PackBitPackedPolynomialParams,
        payload: PackBitPackedPolynomialPayload<'_>,
    ) -> PackBitPackedPolynomialReturn {
        check_ring_match(&params.ring, payload.polynomial.ring())?;
        let min_bits = params.ring.modulus_bits();
        if params.bit_width < min_bits || params.bit_width > MAX_UNSIGNED_BIT_PACK_WIDTH {
            return Err(LatticeRingError::BitWidthOutOfBounds {
                min_bits,
                max_bits: MAX_UNSIGNED_BIT_PACK_WIDTH,
                actual_bits: params.bit_width,
            });
        }
        let expected_bytes = exact_packed_byte_len(params.ring.degree(), params.bit_width);
        let mut bytes = Vec::with_capacity(expected_bytes);
        pack_bitfields_into(
            payload.polynomial.coefficients(),
            params.bit_width,
            &mut bytes,
        );
        Ok(PackBitPackedPolynomialSuccessReturn { bytes })
    }

    pub(super) fn unpack_bit_packed_polynomial_impl(
        params: UnpackBitPackedPolynomialParams,
        payload: UnpackBitPackedPolynomialPayload<'_>,
    ) -> UnpackBitPackedPolynomialReturn {
        let min_bits = params.ring.modulus_bits();
        if params.bit_width < min_bits || params.bit_width > MAX_UNSIGNED_BIT_PACK_WIDTH {
            return Err(LatticeRingError::BitWidthOutOfBounds {
                min_bits,
                max_bits: MAX_UNSIGNED_BIT_PACK_WIDTH,
                actual_bits: params.bit_width,
            });
        }
        let expected_bytes = exact_packed_byte_len(params.ring.degree(), params.bit_width);
        if payload.bytes.len() != expected_bytes {
            return Err(LatticeRingError::PackedByteLengthMismatch {
                expected_bytes,
                actual_bytes: payload.bytes.len(),
            });
        }
        let modulus = params.ring.modulus();
        let max_inclusive = modulus.saturating_sub(1);
        let unpacked = unpack_bitfields(
            payload.bytes,
            params.ring.degree().degree(),
            params.bit_width,
        );
        for (index, &actual_value) in unpacked.iter().enumerate() {
            if actual_value >= modulus {
                return Err(LatticeRingError::BitPackedValueOutOfRange {
                    index,
                    max_inclusive,
                    actual_value,
                });
            }
        }
        let polynomial = RingPolynomial::try_new(RingPolynomialConstructorParams {
            ring: params.ring,
            coefficients: unpacked,
        })?;
        Ok(UnpackBitPackedPolynomialSuccessReturn { polynomial })
    }

    pub(super) fn pack_signed_bit_packed_polynomial_impl(
        params: PackSignedBitPackedPolynomialParams,
        payload: PackSignedBitPackedPolynomialPayload<'_>,
    ) -> PackSignedBitPackedPolynomialReturn {
        check_degree_match(params.degree, payload.polynomial.degree())?;
        if params.coefficient_bound == 0 || params.coefficient_bound > MAX_SECRET_PACKED_BOUND {
            return Err(LatticeRingError::SecretBoundOutOfBounds {
                min_bound: 1,
                max_bound: MAX_SECRET_PACKED_BOUND,
                actual_bound: params.coefficient_bound,
            });
        }
        let min_bits = required_signed_bit_width(params.coefficient_bound);
        if params.bit_width < min_bits || params.bit_width > MAX_SIGNED_BIT_PACK_WIDTH {
            return Err(LatticeRingError::BitWidthOutOfBounds {
                min_bits,
                max_bits: MAX_SIGNED_BIT_PACK_WIDTH,
                actual_bits: params.bit_width,
            });
        }
        let bound_i128 = i128::from(params.coefficient_bound);
        let mut biased = Vec::with_capacity(params.degree.degree());
        for (index, &coeff) in payload.polynomial.coefficients().iter().enumerate() {
            let abs_val = coeff.unsigned_abs();
            if abs_val > params.coefficient_bound {
                return Err(LatticeRingError::BitPackedValueOutOfRange {
                    index,
                    max_inclusive: params.coefficient_bound,
                    actual_value: abs_val,
                });
            }
            let u_val = u64::try_from(i128::from(coeff).wrapping_add(bound_i128)).unwrap_or(0);
            biased.push(u_val);
        }
        let expected_bytes = exact_packed_byte_len(params.degree, params.bit_width);
        let mut bytes = Vec::with_capacity(expected_bytes);
        pack_bitfields_into(&biased, params.bit_width, &mut bytes);
        biased.as_mut_slice().zeroize();
        Ok(PackSignedBitPackedPolynomialSuccessReturn { bytes })
    }

    pub(super) fn unpack_signed_bit_packed_polynomial_impl(
        params: UnpackSignedBitPackedPolynomialParams,
        payload: UnpackSignedBitPackedPolynomialPayload<'_>,
    ) -> UnpackSignedBitPackedPolynomialReturn {
        if params.coefficient_bound == 0 || params.coefficient_bound > MAX_SECRET_PACKED_BOUND {
            return Err(LatticeRingError::SecretBoundOutOfBounds {
                min_bound: 1,
                max_bound: MAX_SECRET_PACKED_BOUND,
                actual_bound: params.coefficient_bound,
            });
        }
        let min_bits = required_signed_bit_width(params.coefficient_bound);
        if params.bit_width < min_bits || params.bit_width > MAX_SIGNED_BIT_PACK_WIDTH {
            return Err(LatticeRingError::BitWidthOutOfBounds {
                min_bits,
                max_bits: MAX_SIGNED_BIT_PACK_WIDTH,
                actual_bits: params.bit_width,
            });
        }
        let expected_bytes = exact_packed_byte_len(params.degree, params.bit_width);
        if payload.bytes.len() != expected_bytes {
            return Err(LatticeRingError::PackedByteLengthMismatch {
                expected_bytes,
                actual_bytes: payload.bytes.len(),
            });
        }
        let max_inclusive = params.coefficient_bound.saturating_mul(2);
        let bound_i128 = i128::from(params.coefficient_bound);
        let mut unpacked =
            unpack_bitfields(payload.bytes, params.degree.degree(), params.bit_width);
        let mut coefficients = Vec::with_capacity(params.degree.degree());
        for (index, &actual_value) in unpacked.iter().enumerate() {
            if actual_value > max_inclusive {
                unpacked.as_mut_slice().zeroize();
                coefficients.as_mut_slice().zeroize();
                return Err(LatticeRingError::BitPackedValueOutOfRange {
                    index,
                    max_inclusive,
                    actual_value,
                });
            }
            let signed_val =
                i64::try_from(i128::from(actual_value).wrapping_sub(bound_i128)).unwrap_or(0);
            coefficients.push(signed_val);
        }
        unpacked.as_mut_slice().zeroize();
        let polynomial = SignedPolynomial::try_new(SignedPolynomialConstructorParams {
            degree: params.degree,
            coefficients,
        })?;
        Ok(UnpackSignedBitPackedPolynomialSuccessReturn { polynomial })
    }
}
