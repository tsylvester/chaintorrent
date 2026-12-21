//! Validated ring/CRT descriptors, canonical/signed/NTT/CRT polynomial constructors, Barrett reduction methods,
//! and zeroize-on-drop `Drop` implementations for [`super`].

use zeroize::{Zeroize, ZeroizeOnDrop};

use super::interface::{
    CompositeCrtRingDescriptor, CompositeCrtRingDescriptorConstructorParams,
    CompositeCrtRingDescriptorTryNewReturn, CrtRingPolynomial, CrtRingPolynomialConstructorParams,
    CrtRingPolynomialTryNewReturn, CyclotomicDegree, CyclotomicDegreeTryFromDegreeReturn,
    CyclotomicDegreeTryFromNameReturn, LatticeRingError, MAX_PRIME_MODULUS, MIN_PRIME_MODULUS,
    ModulusSplittingKind, NTT_INCOMPLETE_LAYERS_D128, NTT_INCOMPLETE_LAYERS_D256,
    NTT_QUADRATIC_SLOTS_D128, NTT_QUADRATIC_SLOTS_D256, NttEvaluationBacking, NttPolynomial,
    PrimeRingDescriptor, PrimeRingDescriptorConstructorParams, PrimeRingDescriptorTryNewReturn,
    RING_DEGREE_PRIMARY, RING_DEGREE_ZKP, RingPolynomial, RingPolynomialConstructorParams,
    RingPolynomialTryNewReturn, SignedPolynomial, SignedPolynomialConstructorParams,
    SignedPolynomialTryNewReturn, SignedRingOperation,
};
pub(super) use super::number_theory::{
    build_incomplete_ntt_tables, ct_add_mod, ct_neg_mod, ct_reduce_once, ct_sub_mod, is_prime_u64,
    low_u64, mod_pow_public, smallest_primitive_fourth_root,
};

impl CyclotomicDegree {
    /// Returns the total canonical lowercase spelling (`"d256"` or `"d128"`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Primary256 => "d256",
            Self::Subring128 => "d128",
        }
    }

    /// Returns the polynomial degree `d` (`256` or `128`).
    #[must_use]
    pub const fn degree(self) -> usize {
        match self {
            Self::Primary256 => RING_DEGREE_PRIMARY,
            Self::Subring128 => RING_DEGREE_ZKP,
        }
    }

    /// Returns the incomplete negacyclic NTT butterfly layer count (`7` or `6`).
    #[must_use]
    pub const fn ntt_layers(self) -> usize {
        match self {
            Self::Primary256 => NTT_INCOMPLETE_LAYERS_D256,
            Self::Subring128 => NTT_INCOMPLETE_LAYERS_D128,
        }
    }

    /// Returns the degree-`2` quadratic evaluation slot count `d / 2` (`128` or `64`).
    #[must_use]
    pub const fn quadratic_slots(self) -> usize {
        match self {
            Self::Primary256 => NTT_QUADRATIC_SLOTS_D256,
            Self::Subring128 => NTT_QUADRATIC_SLOTS_D128,
        }
    }

    /// Admits a numeric cyclotomic degree (`256` or `128`).
    pub const fn try_from_degree(degree: usize) -> CyclotomicDegreeTryFromDegreeReturn {
        if degree == RING_DEGREE_PRIMARY {
            Ok(Self::Primary256)
        } else if degree == RING_DEGREE_ZKP {
            Ok(Self::Subring128)
        } else {
            Err(LatticeRingError::UnsupportedCyclotomicDegree {
                actual_degree: degree,
            })
        }
    }

    /// Admits boundary text matching a closed spelling in [`CyclotomicDegree::ALL`].
    pub fn try_from_name(name: &str) -> CyclotomicDegreeTryFromNameReturn {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(LatticeRingError::UnknownCyclotomicDegreeName {
            unrecognized_name: String::from(name),
        })
    }
}

impl TryFrom<&str> for CyclotomicDegree {
    type Error = LatticeRingError;

    fn try_from(value: &str) -> CyclotomicDegreeTryFromNameReturn {
        Self::try_from_name(value)
    }
}

impl ModulusSplittingKind {
    /// Returns the total canonical snake-case spelling (`"five_mod_eight"` or `"incomplete_ntt_native"`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::FiveModEight => "five_mod_eight",
            Self::IncompleteNttNative => "incomplete_ntt_native",
        }
    }
}

impl SignedRingOperation {
    /// Returns the total canonical snake-case spelling (`"signed_add"`, `"signed_sub"`, `"signed_negacyclic_mul"`,
    /// `"signed_negacyclic_inner_product"`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Add => "signed_add",
            Self::Sub => "signed_sub",
            Self::NegacyclicMul => "signed_negacyclic_mul",
            Self::NegacyclicInnerProduct => "signed_negacyclic_inner_product",
        }
    }
}

impl PrimeRingDescriptor {
    /// Validates `params.modulus` bounds, deterministic `u64` Miller–Rabin primality, and cyclotomic splitting, and
    /// precomputes canonical roots, twiddles, and `u128` Barrett constants.
    pub fn try_new(
        params: PrimeRingDescriptorConstructorParams,
    ) -> PrimeRingDescriptorTryNewReturn {
        if !(MIN_PRIME_MODULUS..=MAX_PRIME_MODULUS).contains(&params.modulus) {
            return Err(LatticeRingError::ModulusOutOfBounds {
                min_modulus: MIN_PRIME_MODULUS,
                max_modulus: MAX_PRIME_MODULUS,
                actual_modulus: params.modulus,
            });
        }
        if !is_prime_u64(params.modulus) {
            return Err(LatticeRingError::CompositeModulus {
                modulus: params.modulus,
            });
        }
        let d_u64 = u64::try_from(params.degree.degree()).unwrap_or(256);
        let p_minus_one = params.modulus.saturating_sub(1);
        let is_five_mod_eight = (params.modulus & 7) == 5;
        let is_ntt_native = p_minus_one.checked_rem(d_u64) == Some(0);
        if !is_five_mod_eight && !is_ntt_native {
            return Err(LatticeRingError::IncompatibleModulusSplitting {
                degree: params.degree,
                modulus: params.modulus,
            });
        }

        let modulus_bits = u64::BITS.saturating_sub(params.modulus.leading_zeros());
        let two_k = modulus_bits.saturating_mul(2);
        let two_pow_2k = 1_u128.wrapping_shl(two_k);
        let barrett_product_mu = low_u64(
            two_pow_2k
                .checked_div(u128::from(params.modulus))
                .unwrap_or(0),
        );
        let barrett_u64_mu = low_u64(
            (1_u128 << 64)
                .checked_div(u128::from(params.modulus))
                .unwrap_or(0),
        );

        if is_five_mod_eight {
            Ok(Self {
                degree: params.degree,
                modulus: params.modulus,
                splitting_kind: ModulusSplittingKind::FiveModEight,
                modulus_bits,
                canonical_root: smallest_primitive_fourth_root(params.modulus),
                forward_twiddles: Vec::new(),
                inverse_twiddles: Vec::new(),
                slot_roots: Vec::new(),
                half_degree_inv: 0,
                barrett_product_mu,
                barrett_u64_mu,
            })
        } else {
            let tables = build_incomplete_ntt_tables(params.modulus, params.degree);
            Ok(Self {
                degree: params.degree,
                modulus: params.modulus,
                splitting_kind: ModulusSplittingKind::IncompleteNttNative,
                modulus_bits,
                canonical_root: tables.psi_d,
                forward_twiddles: tables.forward_twiddles,
                inverse_twiddles: tables.inverse_twiddles,
                slot_roots: tables.slot_roots,
                half_degree_inv: tables.half_degree_inv,
                barrett_product_mu,
                barrett_u64_mu,
            })
        }
    }

    /// Returns the validated [`CyclotomicDegree`].
    #[must_use]
    pub const fn degree(&self) -> CyclotomicDegree {
        self.degree
    }

    /// Returns the verified `u64` prime modulus `p`.
    #[must_use]
    pub const fn modulus(&self) -> u64 {
        self.modulus
    }

    /// Returns the prime splitting classification.
    #[must_use]
    pub const fn splitting_kind(&self) -> ModulusSplittingKind {
        self.splitting_kind
    }

    /// Returns the bit width `u64::BITS - modulus.leading_zeros()` (`3..=62`).
    #[must_use]
    pub const fn modulus_bits(&self) -> u32 {
        self.modulus_bits
    }

    /// Returns the exact canonical `BS33` `u64le` byte length (`2048` for `Primary256`, `1024` for `Subring128`).
    #[must_use]
    pub const fn u64le_byte_length(&self) -> usize {
        match self.degree {
            CyclotomicDegree::Primary256 => 2_048,
            CyclotomicDegree::Subring128 => 1_024,
        }
    }

    /// Constant-time `64`-bit Barrett reduction `value mod p` for arbitrary `value: u64`.
    #[inline]
    pub(super) fn reduce_u64_ct(&self, value: u64) -> u64 {
        let q_hat = low_u64(
            u128::from(value)
                .wrapping_mul(u128::from(self.barrett_u64_mu))
                .wrapping_shr(64),
        );
        let rem = value.wrapping_sub(q_hat.wrapping_mul(self.modulus));
        ct_reduce_once(rem, self.modulus)
    }

    /// Constant-time `128`-bit Barrett reduction `(lhs * rhs) mod p` for `lhs, rhs < p`.
    #[inline]
    pub(super) fn mul_mod_ct(&self, lhs: u64, rhs: u64) -> u64 {
        let x = u128::from(lhs).wrapping_mul(u128::from(rhs));
        let k_minus_one = self.modulus_bits.saturating_sub(1);
        let k_plus_one = self.modulus_bits.saturating_add(1);
        let x1 = low_u64(x.wrapping_shr(k_minus_one));
        let q_hat = u128::from(x1)
            .wrapping_mul(u128::from(self.barrett_product_mu))
            .wrapping_shr(k_plus_one);
        let rem = low_u64(x.wrapping_sub(q_hat.wrapping_mul(u128::from(self.modulus))));
        let r1 = ct_reduce_once(rem, self.modulus);
        ct_reduce_once(r1, self.modulus)
    }
}

impl CompositeCrtRingDescriptor {
    /// Validates distinct `FiveModEight` factor rings sharing [`CyclotomicDegree`] and precomputes `q = p * q_2`
    /// and `p^{-1} mod q_2`.
    pub fn try_new(
        params: CompositeCrtRingDescriptorConstructorParams,
    ) -> CompositeCrtRingDescriptorTryNewReturn {
        let primary_degree = params.primary_ring.degree();
        let auxiliary_degree = params.auxiliary_ring.degree();
        if primary_degree != auxiliary_degree {
            return Err(LatticeRingError::CrtDegreeMismatch {
                primary_degree,
                auxiliary_degree,
            });
        }
        if params.primary_ring.splitting_kind() != ModulusSplittingKind::FiveModEight {
            return Err(LatticeRingError::CrtSplittingNotFiveModEight {
                modulus: params.primary_ring.modulus(),
                actual_kind: params.primary_ring.splitting_kind(),
            });
        }
        if params.auxiliary_ring.splitting_kind() != ModulusSplittingKind::FiveModEight {
            return Err(LatticeRingError::CrtSplittingNotFiveModEight {
                modulus: params.auxiliary_ring.modulus(),
                actual_kind: params.auxiliary_ring.splitting_kind(),
            });
        }
        let p = params.primary_ring.modulus();
        let q2 = params.auxiliary_ring.modulus();
        if p == q2 {
            return Err(LatticeRingError::DuplicateCrtPrimes { modulus: p });
        }
        let composite_modulus = u128::from(p).checked_mul(u128::from(q2)).unwrap_or(0);
        let primary_inv_mod_auxiliary = mod_pow_public(p, q2.saturating_sub(2), q2);
        Ok(Self {
            degree: primary_degree,
            primary_ring: params.primary_ring,
            auxiliary_ring: params.auxiliary_ring,
            composite_modulus,
            primary_inv_mod_auxiliary,
        })
    }

    /// Returns the shared [`CyclotomicDegree`].
    #[must_use]
    pub const fn degree(&self) -> CyclotomicDegree {
        self.degree
    }

    /// Returns the primary `FiveModEight` factor ring `R_p`.
    #[must_use]
    pub const fn primary_ring(&self) -> &PrimeRingDescriptor {
        &self.primary_ring
    }

    /// Returns the auxiliary `FiveModEight` factor ring `R_{q_2}`.
    #[must_use]
    pub const fn auxiliary_ring(&self) -> &PrimeRingDescriptor {
        &self.auxiliary_ring
    }

    /// Returns the exact composite modulus `q = p * q_2`.
    #[must_use]
    pub const fn composite_modulus(&self) -> u128 {
        self.composite_modulus
    }

    /// Returns Garner's multiplicative inverse `p^{-1} mod q_2`.
    #[must_use]
    pub const fn primary_inv_mod_auxiliary(&self) -> u64 {
        self.primary_inv_mod_auxiliary
    }
}

impl RingPolynomial {
    /// Validates exact degree length and canonical `< modulus` residues, taking zeroizing custody of `coefficients`.
    pub fn try_new(mut params: RingPolynomialConstructorParams) -> RingPolynomialTryNewReturn {
        let expected_count = params.ring.degree().degree();
        let actual_count = params.coefficients.len();
        if actual_count != expected_count {
            params.coefficients.as_mut_slice().zeroize();
            params.coefficients.zeroize();
            return Err(LatticeRingError::CoefficientCountMismatch {
                expected_count,
                actual_count,
            });
        }
        let modulus = params.ring.modulus();
        for (index, &actual_residue) in params.coefficients.iter().enumerate() {
            if actual_residue >= modulus {
                params.coefficients.as_mut_slice().zeroize();
                params.coefficients.zeroize();
                return Err(LatticeRingError::ResidueExceedsModulus {
                    index,
                    modulus,
                    actual_residue,
                });
            }
        }
        Ok(Self {
            ring: params.ring,
            coefficients: params.coefficients,
        })
    }

    /// Returns the owning [`PrimeRingDescriptor`].
    #[must_use]
    pub const fn ring(&self) -> &PrimeRingDescriptor {
        &self.ring
    }

    /// Returns the polynomial's [`CyclotomicDegree`].
    #[must_use]
    pub const fn degree(&self) -> CyclotomicDegree {
        self.ring.degree()
    }

    /// Borrows the canonical residue slice (`< ring.modulus()`).
    #[must_use]
    pub fn coefficients(&self) -> &[u64] {
        &self.coefficients
    }
}

impl Drop for RingPolynomial {
    fn drop(&mut self) {
        self.coefficients.as_mut_slice().zeroize();
        #[cfg(test)]
        super::test::observe_scrubbed_u64_slice(&self.coefficients);
        self.coefficients.zeroize();
    }
}

impl ZeroizeOnDrop for RingPolynomial {}

impl SignedPolynomial {
    /// Validates exact degree length and excludes `i64::MIN`, taking zeroizing custody of `coefficients`.
    pub fn try_new(mut params: SignedPolynomialConstructorParams) -> SignedPolynomialTryNewReturn {
        let expected_count = params.degree.degree();
        let actual_count = params.coefficients.len();
        if actual_count != expected_count {
            params.coefficients.as_mut_slice().zeroize();
            params.coefficients.zeroize();
            return Err(LatticeRingError::CoefficientCountMismatch {
                expected_count,
                actual_count,
            });
        }
        for (index, &coeff) in params.coefficients.iter().enumerate() {
            if coeff == i64::MIN {
                params.coefficients.as_mut_slice().zeroize();
                params.coefficients.zeroize();
                return Err(LatticeRingError::SignedCoefficientMinOverflow { index });
            }
        }
        Ok(Self {
            degree: params.degree,
            coefficients: params.coefficients,
        })
    }

    /// Returns the polynomial's [`CyclotomicDegree`].
    #[must_use]
    pub const fn degree(&self) -> CyclotomicDegree {
        self.degree
    }

    /// Borrows the signed integer coefficient slice in `(-i64::MAX)..=i64::MAX`.
    #[must_use]
    pub fn coefficients(&self) -> &[i64] {
        &self.coefficients
    }
}

impl Drop for SignedPolynomial {
    fn drop(&mut self) {
        self.coefficients.as_mut_slice().zeroize();
        #[cfg(test)]
        super::test::observe_scrubbed_i64_slice(&self.coefficients);
        self.coefficients.zeroize();
    }
}

impl ZeroizeOnDrop for SignedPolynomial {}

impl NttPolynomial {
    /// Returns the owning [`PrimeRingDescriptor`].
    #[must_use]
    pub const fn ring(&self) -> &PrimeRingDescriptor {
        &self.ring
    }

    /// Returns the evaluation representation's [`CyclotomicDegree`].
    #[must_use]
    pub const fn degree(&self) -> CyclotomicDegree {
        self.ring.degree()
    }

    /// Returns the degree-`2` quadratic slot count (`128` on `Primary256`, `64` on `Subring128`).
    #[must_use]
    pub const fn slot_count(&self) -> usize {
        self.ring.degree().quadratic_slots()
    }
}

impl Drop for NttPolynomial {
    fn drop(&mut self) {
        match &mut self.backing {
            NttEvaluationBacking::Native { slots } => {
                for slot in slots.iter_mut() {
                    slot.zeroize();
                }
                #[cfg(test)]
                super::test::observe_scrubbed_slot_slice(slots);
                slots.clear();
            }
            NttEvaluationBacking::CrtFiveModEight {
                limb_slots,
                magnitude_bound,
            } => {
                for limb in limb_slots {
                    for slot in limb.iter_mut() {
                        slot.zeroize();
                    }
                    #[cfg(test)]
                    super::test::observe_scrubbed_slot_slice(limb);
                    limb.clear();
                }
                magnitude_bound.zeroize();
            }
        }
    }
}

impl ZeroizeOnDrop for NttPolynomial {}

impl CrtRingPolynomial {
    /// Validates that `params.primary` and `params.auxiliary` match `params.crt_ring` factor descriptors.
    pub fn try_new(params: CrtRingPolynomialConstructorParams) -> CrtRingPolynomialTryNewReturn {
        if params.primary.ring() != params.crt_ring.primary_ring() {
            return Err(LatticeRingError::RingDescriptorMismatch {
                expected_degree: params.crt_ring.primary_ring().degree(),
                expected_modulus: params.crt_ring.primary_ring().modulus(),
                actual_degree: params.primary.ring().degree(),
                actual_modulus: params.primary.ring().modulus(),
            });
        }
        if params.auxiliary.ring() != params.crt_ring.auxiliary_ring() {
            return Err(LatticeRingError::RingDescriptorMismatch {
                expected_degree: params.crt_ring.auxiliary_ring().degree(),
                expected_modulus: params.crt_ring.auxiliary_ring().modulus(),
                actual_degree: params.auxiliary.ring().degree(),
                actual_modulus: params.auxiliary.ring().modulus(),
            });
        }
        Ok(Self {
            crt_ring: params.crt_ring,
            primary: params.primary,
            auxiliary: params.auxiliary,
        })
    }

    /// Returns the validated [`CompositeCrtRingDescriptor`].
    #[must_use]
    pub const fn crt_ring(&self) -> &CompositeCrtRingDescriptor {
        &self.crt_ring
    }

    /// Returns the primary `R_p` residue component.
    #[must_use]
    pub const fn primary(&self) -> &RingPolynomial {
        &self.primary
    }

    /// Returns the auxiliary `R_{q_2}` residue component.
    #[must_use]
    pub const fn auxiliary(&self) -> &RingPolynomial {
        &self.auxiliary
    }
}
