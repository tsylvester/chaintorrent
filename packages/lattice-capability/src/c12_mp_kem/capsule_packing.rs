//! Compressed `O(1)` capsule bit-field quantization, `pack_capsule`, and `unpack_capsule` implementations for
//! [`super::C12MpKemEngine`].

use protocol_products::capsule_and_key_forms::{
    MAX_C12_MP_CAPSULE_C_A_BYTES, MAX_C12_MP_CAPSULE_C_U_BYTES, MIN_C12_MP_CAPSULE_C_A_BYTES,
    MIN_C12_MP_CAPSULE_C_U_BYTES,
};

use crate::discrete_gaussian::IDiscreteGaussianCapability;
use crate::mp12_trapdoor::IMp12TrapdoorCapability;
use crate::ntt_ring::{
    ILatticeRingCapability, PackBitPackedPolynomialParams, PackBitPackedPolynomialPayload,
    PrimeRingDescriptor, RING_DEGREE_PRIMARY, RingPolynomial, RingPolynomialConstructorParams,
    UnpackBitPackedPolynomialParams, UnpackBitPackedPolynomialPayload,
};

use super::descriptors::BYTES_PER_BIT_D256;
use super::interface::{
    C12MpCapsule, C12MpCapsuleConstructorParams, C12MpComponentKind, C12MpKemError,
    InternalRingPolyReturn, PackedC12MpCapsule,
};
use super::interface_ops::{
    C12MpKemEngine, PackCapsuleParams, PackCapsulePayload, PackCapsuleReturn,
    PackCapsuleSuccessReturn, UnpackCapsuleParams, UnpackCapsulePayload, UnpackCapsuleReturn,
    UnpackCapsuleSuccessReturn,
};
use super::public_bundles::validate_non_zero_bounded_slice;

pub(super) fn compress_residue_mod_p(residue: u64, modulus: u64, bit_width: u32) -> u64 {
    let two_p = u128::from(modulus).saturating_mul(2).max(1);
    let scale = 1_u128.wrapping_shl(bit_width);
    let mask = scale.saturating_sub(1);
    let numer = u128::from(residue)
        .saturating_mul(2)
        .saturating_mul(scale)
        .saturating_add(u128::from(modulus));
    let rounded = numer.checked_div(two_p).unwrap_or(0) & mask;
    u64::try_from(rounded).unwrap_or(0)
}

pub(super) fn decompress_residue_mod_p(compressed: u64, modulus: u64, bit_width: u32) -> u64 {
    let shift_plus_one = bit_width.saturating_add(1);
    let half = 1_u128.wrapping_shl(bit_width);
    let numer = u128::from(compressed)
        .saturating_mul(2)
        .saturating_mul(u128::from(modulus))
        .saturating_add(half);
    let reduced = numer
        .wrapping_shr(shift_plus_one)
        .checked_rem(u128::from(modulus).max(1))
        .unwrap_or(0);
    u64::try_from(reduced).unwrap_or(0)
}

pub(super) fn pack_le_bitfields(values: &[u64], bit_width: u32, out: &mut Vec<u8>) {
    let mask = 1_u128.wrapping_shl(bit_width).saturating_sub(1);
    let mut acc: u128 = 0;
    let mut acc_bits: u32 = 0;
    for &val in values {
        let masked = u128::from(val) & mask;
        acc |= masked.wrapping_shl(acc_bits);
        acc_bits = acc_bits.saturating_add(bit_width);
        while acc_bits >= 8 {
            let low = u8::try_from(acc & 0xFF).unwrap_or(0);
            out.push(low);
            acc = acc.wrapping_shr(8);
            acc_bits = acc_bits.saturating_sub(8);
        }
    }
}

pub(super) fn unpack_le_bitfields(bytes: &[u8], count: usize, bit_width: u32) -> Vec<u64> {
    let mask = 1_u128.wrapping_shl(bit_width).saturating_sub(1);
    let mut out = Vec::with_capacity(count);
    let mut acc: u128 = 0;
    let mut acc_bits: u32 = 0;
    let mut iter = bytes.iter();
    while out.len() < count {
        while acc_bits < bit_width {
            let b = u128::from(iter.next().copied().unwrap_or(0));
            acc |= b.wrapping_shl(acc_bits);
            acc_bits = acc_bits.saturating_add(8);
        }
        let val = u64::try_from(acc & mask).unwrap_or(0);
        out.push(val);
        acc = acc.wrapping_shr(bit_width);
        acc_bits = acc_bits.saturating_sub(bit_width);
    }
    out
}

impl<R, G, T> C12MpKemEngine<R, G, T>
where
    R: ILatticeRingCapability,
    G: IDiscreteGaussianCapability,
    T: IMp12TrapdoorCapability,
{
    pub(super) fn compress_and_pack_ring_poly(
        &self,
        ring: &PrimeRingDescriptor,
        poly: &RingPolynomial,
        bit_width: u32,
        packed_out: &mut Vec<u8>,
    ) -> InternalRingPolyReturn {
        if bit_width == ring.modulus_bits() {
            let packed = self
                .ring_capability
                .pack_bit_packed_polynomial(
                    PackBitPackedPolynomialParams {
                        ring: ring.clone(),
                        bit_width,
                    },
                    PackBitPackedPolynomialPayload { polynomial: poly },
                )
                .map_err(C12MpKemError::LatticeRing)?
                .bytes;
            packed_out.extend_from_slice(&packed);
            return Ok(poly.clone());
        }

        let modulus = ring.modulus();
        let mut compressed = Vec::with_capacity(RING_DEGREE_PRIMARY);
        let mut decompressed = Vec::with_capacity(RING_DEGREE_PRIMARY);
        for &residue in poly.coefficients() {
            let q = compress_residue_mod_p(residue, modulus, bit_width);
            compressed.push(q);
            decompressed.push(decompress_residue_mod_p(q, modulus, bit_width));
        }
        pack_le_bitfields(&compressed, bit_width, packed_out);
        RingPolynomial::try_new(RingPolynomialConstructorParams {
            ring: ring.clone(),
            coefficients: decompressed,
        })
        .map_err(C12MpKemError::LatticeRing)
    }

    fn unpack_and_decompress_ring_poly(
        &self,
        ring: &PrimeRingDescriptor,
        slice: &[u8],
        bit_width: u32,
    ) -> InternalRingPolyReturn {
        if bit_width == ring.modulus_bits() {
            return self
                .ring_capability
                .unpack_bit_packed_polynomial(
                    UnpackBitPackedPolynomialParams {
                        ring: ring.clone(),
                        bit_width,
                    },
                    UnpackBitPackedPolynomialPayload { bytes: slice },
                )
                .map(|r| r.polynomial)
                .map_err(C12MpKemError::LatticeRing);
        }
        let modulus = ring.modulus();
        let unpacked = unpack_le_bitfields(slice, RING_DEGREE_PRIMARY, bit_width);
        let decompressed: Vec<u64> = unpacked
            .into_iter()
            .map(|q| decompress_residue_mod_p(q, modulus, bit_width))
            .collect();
        RingPolynomial::try_new(RingPolynomialConstructorParams {
            ring: ring.clone(),
            coefficients: decompressed,
        })
        .map_err(C12MpKemError::LatticeRing)
    }

    pub(super) fn pack_capsule_impl(
        &self,
        _params: PackCapsuleParams,
        payload: PackCapsulePayload<'_>,
    ) -> PackCapsuleReturn {
        let cap = payload.capsule;
        let desc = cap.descriptor();
        let ring = desc.gadget_descriptor().ring();
        let mu0 = desc.gadget_descriptor().base_columns();
        let comp = desc.capsule_compression();
        let mut c_a_bytes = Vec::with_capacity(comp.packed_c_a_byte_length());
        let mut c_u_bytes = Vec::with_capacity(comp.packed_c_u_byte_length());
        for (idx, poly) in cap.c_a().iter().enumerate() {
            let bw = if idx < mu0 {
                comp.c0_base_bits()
            } else {
                comp.c0_hint_bits()
            };
            let _ = self.compress_and_pack_ring_poly(ring, poly, bw, &mut c_a_bytes)?;
        }
        let _ =
            self.compress_and_pack_ring_poly(ring, cap.c_u(), comp.cu_bits(), &mut c_u_bytes)?;
        Ok(PackCapsuleSuccessReturn {
            packed: PackedC12MpCapsule {
                c_a_bytes,
                c_u_bytes,
            },
        })
    }

    pub(super) fn unpack_capsule_impl(
        &self,
        params: UnpackCapsuleParams,
        payload: UnpackCapsulePayload<'_>,
    ) -> UnpackCapsuleReturn {
        validate_non_zero_bounded_slice(
            payload.c_a_bytes,
            C12MpComponentKind::CapsuleCA,
            MIN_C12_MP_CAPSULE_C_A_BYTES,
            MAX_C12_MP_CAPSULE_C_A_BYTES,
        )?;
        validate_non_zero_bounded_slice(
            payload.c_u_bytes,
            C12MpComponentKind::CapsuleCU,
            MIN_C12_MP_CAPSULE_C_U_BYTES,
            MAX_C12_MP_CAPSULE_C_U_BYTES,
        )?;

        let desc = &params.expected_descriptor;
        let comp = desc.capsule_compression();
        if payload.c_a_bytes.len() != comp.packed_c_a_byte_length() {
            return Err(C12MpKemError::ComponentByteLengthOutOfBounds {
                component: C12MpComponentKind::CapsuleCA,
                min_bytes: comp.packed_c_a_byte_length(),
                max_bytes: comp.packed_c_a_byte_length(),
                actual_bytes: payload.c_a_bytes.len(),
            });
        }
        if payload.c_u_bytes.len() != comp.packed_c_u_byte_length() {
            return Err(C12MpKemError::ComponentByteLengthOutOfBounds {
                component: C12MpComponentKind::CapsuleCU,
                min_bytes: comp.packed_c_u_byte_length(),
                max_bytes: comp.packed_c_u_byte_length(),
                actual_bytes: payload.c_u_bytes.len(),
            });
        }

        let gad = desc.gadget_descriptor();
        let ring = gad.ring();
        let mu0 = gad.base_columns();
        let mu = gad.extended_columns();
        let base_poly_bytes =
            BYTES_PER_BIT_D256.saturating_mul(usize::try_from(comp.c0_base_bits()).unwrap_or(0));
        let hint_poly_bytes =
            BYTES_PER_BIT_D256.saturating_mul(usize::try_from(comp.c0_hint_bits()).unwrap_or(0));

        let mut c_a = Vec::with_capacity(mu);
        let mut offset: usize = 0;
        for idx in 0..mu {
            let (bw, step) = if idx < mu0 {
                (comp.c0_base_bits(), base_poly_bytes)
            } else {
                (comp.c0_hint_bits(), hint_poly_bytes)
            };
            let end = offset.saturating_add(step);
            let slice = payload.c_a_bytes.get(offset..end).unwrap_or(&[]);
            c_a.push(self.unpack_and_decompress_ring_poly(ring, slice, bw)?);
            offset = end;
        }
        let c_u = self.unpack_and_decompress_ring_poly(ring, payload.c_u_bytes, comp.cu_bits())?;

        let capsule = C12MpCapsule::try_new(C12MpCapsuleConstructorParams {
            descriptor: params.expected_descriptor,
            c_a,
            c_u,
            packed_components: PackedC12MpCapsule {
                c_a_bytes: payload.c_a_bytes.to_vec(),
                c_u_bytes: payload.c_u_bytes.to_vec(),
            },
        })?;
        Ok(UnpackCapsuleSuccessReturn { capsule })
    }
}
