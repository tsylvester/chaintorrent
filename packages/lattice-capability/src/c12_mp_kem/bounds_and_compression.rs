//! Validated constructors and getters for [`super::C12MpCapsuleCompression`] and [`super::C12MpInvariantBounds`].

use protocol_products::capsule_and_key_forms::{
    MAX_C12_MP_CAPSULE_C_A_BYTES, MAX_C12_MP_CAPSULE_C_U_BYTES, MIN_C12_MP_CAPSULE_C_A_BYTES,
    MIN_C12_MP_CAPSULE_C_U_BYTES,
};

use crate::ntt_ring::{MAX_SECRET_PACKED_BOUND, MAX_UNSIGNED_BIT_PACK_WIDTH};

use super::descriptors::BYTES_PER_BIT_D256;
use super::interface::{
    C12MpCapsuleCompression, C12MpCapsuleCompressionConstructorParams,
    C12MpCapsuleCompressionTryNewReturn, C12MpComponentKind, C12MpInvariantBounds,
    C12MpInvariantBoundsConstructorParams, C12MpInvariantBoundsTryNewReturn, C12MpKemError,
    MIN_CAPSULE_CA_BIT_WIDTH, MIN_CAPSULE_CU_BIT_WIDTH,
};

const TWO_HINT_BYTES_PER_BIT_D256: usize = 64;

impl C12MpCapsuleCompression {
    /// Validates subvector bit widths and checked `d = 256` packed `(c_a, c_u)` byte lengths against product bounds.
    pub fn try_new(
        params: C12MpCapsuleCompressionConstructorParams,
    ) -> C12MpCapsuleCompressionTryNewReturn {
        let max_bits = params.modulus_bits.min(MAX_UNSIGNED_BIT_PACK_WIDTH);
        if params.c0_base_bits < MIN_CAPSULE_CA_BIT_WIDTH || params.c0_base_bits > max_bits {
            return Err(C12MpKemError::CapsuleBitWidthOutOfBounds {
                component: C12MpComponentKind::CapsuleC0Base,
                min_bits: MIN_CAPSULE_CA_BIT_WIDTH,
                max_bits: params.modulus_bits,
                actual_bits: params.c0_base_bits,
            });
        }
        if params.c0_hint_bits < MIN_CAPSULE_CA_BIT_WIDTH || params.c0_hint_bits > max_bits {
            return Err(C12MpKemError::CapsuleBitWidthOutOfBounds {
                component: C12MpComponentKind::CapsuleC0Hint,
                min_bits: MIN_CAPSULE_CA_BIT_WIDTH,
                max_bits: params.modulus_bits,
                actual_bits: params.c0_hint_bits,
            });
        }
        if params.cu_bits < MIN_CAPSULE_CU_BIT_WIDTH || params.cu_bits > max_bits {
            return Err(C12MpKemError::CapsuleBitWidthOutOfBounds {
                component: C12MpComponentKind::CapsuleCU,
                min_bits: MIN_CAPSULE_CU_BIT_WIDTH,
                max_bits: params.modulus_bits,
                actual_bits: params.cu_bits,
            });
        }

        let base_bits_usize = usize::try_from(params.c0_base_bits).unwrap_or(0);
        let hint_bits_usize = usize::try_from(params.c0_hint_bits).unwrap_or(0);
        let cu_bits_usize = usize::try_from(params.cu_bits).unwrap_or(0);
        let bytes_per_bit = BYTES_PER_BIT_D256;

        let base_bytes_opt = params
            .base_columns
            .checked_mul(bytes_per_bit)
            .and_then(|v| v.checked_mul(base_bits_usize));
        let hint_bytes_opt = TWO_HINT_BYTES_PER_BIT_D256.checked_mul(hint_bits_usize);
        let packed_c_a_byte_length = match (base_bytes_opt, hint_bytes_opt) {
            (Some(b_len), Some(h_len)) => match b_len.checked_add(h_len) {
                Some(total) => total,
                None => {
                    return Err(C12MpKemError::ComponentByteLengthOutOfBounds {
                        component: C12MpComponentKind::CapsuleCA,
                        min_bytes: MIN_C12_MP_CAPSULE_C_A_BYTES,
                        max_bytes: MAX_C12_MP_CAPSULE_C_A_BYTES,
                        actual_bytes: usize::MAX,
                    });
                }
            },
            (None, Some(_) | None) | (Some(_), None) => {
                return Err(C12MpKemError::ComponentByteLengthOutOfBounds {
                    component: C12MpComponentKind::CapsuleCA,
                    min_bytes: MIN_C12_MP_CAPSULE_C_A_BYTES,
                    max_bytes: MAX_C12_MP_CAPSULE_C_A_BYTES,
                    actual_bytes: usize::MAX,
                });
            }
        };
        if !(MIN_C12_MP_CAPSULE_C_A_BYTES..=MAX_C12_MP_CAPSULE_C_A_BYTES)
            .contains(&packed_c_a_byte_length)
        {
            return Err(C12MpKemError::ComponentByteLengthOutOfBounds {
                component: C12MpComponentKind::CapsuleCA,
                min_bytes: MIN_C12_MP_CAPSULE_C_A_BYTES,
                max_bytes: MAX_C12_MP_CAPSULE_C_A_BYTES,
                actual_bytes: packed_c_a_byte_length,
            });
        }

        let packed_c_u_byte_length = match bytes_per_bit.checked_mul(cu_bits_usize) {
            Some(total) => total,
            None => {
                return Err(C12MpKemError::ComponentByteLengthOutOfBounds {
                    component: C12MpComponentKind::CapsuleCU,
                    min_bytes: MIN_C12_MP_CAPSULE_C_U_BYTES,
                    max_bytes: MAX_C12_MP_CAPSULE_C_U_BYTES,
                    actual_bytes: usize::MAX,
                });
            }
        };
        if !(MIN_C12_MP_CAPSULE_C_U_BYTES..=MAX_C12_MP_CAPSULE_C_U_BYTES)
            .contains(&packed_c_u_byte_length)
        {
            return Err(C12MpKemError::ComponentByteLengthOutOfBounds {
                component: C12MpComponentKind::CapsuleCU,
                min_bytes: MIN_C12_MP_CAPSULE_C_U_BYTES,
                max_bytes: MAX_C12_MP_CAPSULE_C_U_BYTES,
                actual_bytes: packed_c_u_byte_length,
            });
        }

        Ok(Self {
            c0_base_bits: params.c0_base_bits,
            c0_hint_bits: params.c0_hint_bits,
            cu_bits: params.cu_bits,
            packed_c_a_byte_length,
            packed_c_u_byte_length,
        })
    }

    /// Returns the compressed bit width per coefficient of `c_{0, base}`.
    #[must_use]
    pub const fn c0_base_bits(&self) -> u32 {
        self.c0_base_bits
    }

    /// Returns the compressed bit width per coefficient of `c_{0, hint}`.
    #[must_use]
    pub const fn c0_hint_bits(&self) -> u32 {
        self.c0_hint_bits
    }

    /// Returns the compressed bit width per coefficient of `c_u`.
    #[must_use]
    pub const fn cu_bits(&self) -> u32 {
        self.cu_bits
    }

    /// Returns the precomputed exact packed `c_a` byte length.
    #[must_use]
    pub const fn packed_c_a_byte_length(&self) -> usize {
        self.packed_c_a_byte_length
    }

    /// Returns the precomputed exact packed `c_u` byte length.
    #[must_use]
    pub const fn packed_c_u_byte_length(&self) -> usize {
        self.packed_c_u_byte_length
    }
}

impl C12MpInvariantBounds {
    /// Validates `1 <= max_a_head_linf <= (p - 1) / 2`, `max_a_head_linf <= max_credential_linf <= MAX_SECRET_PACKED_BOUND`,
    /// `1 <= max_coset_r_linf <= MAX_SECRET_PACKED_BOUND`, and strictly positive squared `L_2` thresholds.
    pub fn try_new(
        params: C12MpInvariantBoundsConstructorParams,
    ) -> C12MpInvariantBoundsTryNewReturn {
        let Some(mod_minus_one) = params.modulus.checked_sub(1) else {
            return Err(C12MpKemError::InvariantThresholdInvalid);
        };
        let half_modulus = mod_minus_one.wrapping_shr(1);
        if half_modulus == 0
            || params.max_a_head_linf == 0
            || params.max_a_head_linf > half_modulus
            || params.max_credential_linf < params.max_a_head_linf
            || params.max_credential_linf > MAX_SECRET_PACKED_BOUND
            || params.max_coset_r_linf == 0
            || params.max_coset_r_linf > MAX_SECRET_PACKED_BOUND
            || params.max_credential_l2_squared == 0
            || params.max_b1_l2_squared == 0
            || params.max_phi1_l2_squared == 0
            || params.max_phi2_l2_squared == 0
            || params.max_w_perp_l2_squared == 0
        {
            return Err(C12MpKemError::InvariantThresholdInvalid);
        }

        Ok(Self {
            max_a_head_linf: params.max_a_head_linf,
            max_credential_linf: params.max_credential_linf,
            max_credential_l2_squared: params.max_credential_l2_squared,
            max_b1_l2_squared: params.max_b1_l2_squared,
            max_phi1_l2_squared: params.max_phi1_l2_squared,
            max_phi2_l2_squared: params.max_phi2_l2_squared,
            max_w_perp_l2_squared: params.max_w_perp_l2_squared,
            max_coset_r_linf: params.max_coset_r_linf,
        })
    }

    /// Returns the inclusive maximum `‖a_head‖_∞ <= (p - 1) / 2`.
    #[must_use]
    pub const fn max_a_head_linf(&self) -> u64 {
        self.max_a_head_linf
    }

    /// Returns the inclusive maximum full-credential `‖e‖_∞`.
    #[must_use]
    pub const fn max_credential_linf(&self) -> u64 {
        self.max_credential_linf
    }

    /// Returns the inclusive maximum full-credential `‖e‖_2^2`.
    #[must_use]
    pub const fn max_credential_l2_squared(&self) -> u128 {
        self.max_credential_l2_squared
    }

    /// Returns the inclusive maximum `‖b_1‖_2^2`.
    #[must_use]
    pub const fn max_b1_l2_squared(&self) -> u128 {
        self.max_b1_l2_squared
    }

    /// Returns the inclusive maximum `‖Φ_1(e)‖_2^2`.
    #[must_use]
    pub const fn max_phi1_l2_squared(&self) -> u128 {
        self.max_phi1_l2_squared
    }

    /// Returns the inclusive maximum `‖Φ_2(e)‖_2^2`.
    #[must_use]
    pub const fn max_phi2_l2_squared(&self) -> u128 {
        self.max_phi2_l2_squared
    }

    /// Returns the inclusive maximum `‖w_⊥(e)‖_2^2`.
    #[must_use]
    pub const fn max_w_perp_l2_squared(&self) -> u128 {
        self.max_w_perp_l2_squared
    }

    /// Returns the inclusive maximum 1D coset perturbation `‖r‖_∞`.
    #[must_use]
    pub const fn max_coset_r_linf(&self) -> u64 {
        self.max_coset_r_linf
    }
}
