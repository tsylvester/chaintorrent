//! `R_p` residue and automorphism algebra (`add_mod`, `sub_mod`, `neg_mod`, `scale_mod`,
//! `conjugate_automorphism`, `embed_signed`, `center_lift`) and exact `R = Z[X]/(X^d + 1)` signed integer ring
//! operations (`signed_add`, `signed_sub`, `signed_conjugate`, `signed_negacyclic_mul`).

use subtle::{Choice, ConditionallySelectable};

use super::descriptors::{ct_add_mod, ct_neg_mod, ct_sub_mod};
use super::interface::{
    CyclotomicDegree, LatticeRingError, PrimeRingDescriptor, RingPolynomial,
    RingPolynomialConstructorParams, SignedPolynomial, SignedPolynomialConstructorParams,
    SignedRingOperation,
};
use super::interface_ops::{
    CenterLiftParams, CenterLiftPayload, CenterLiftReturn, CenterLiftSuccessReturn,
    EmbedSignedParams, EmbedSignedPayload, EmbedSignedReturn, EmbedSignedSuccessReturn,
    LatticeRingEngine, LatticeRingEngineConstructorParams, RingAddModParams, RingAddModPayload,
    RingAddModReturn, RingAddModSuccessReturn, RingConjugateAutomorphismParams,
    RingConjugateAutomorphismPayload, RingConjugateAutomorphismReturn,
    RingConjugateAutomorphismSuccessReturn, RingNegModParams, RingNegModPayload, RingNegModReturn,
    RingNegModSuccessReturn, RingScaleModParams, RingScaleModPayload, RingScaleModReturn,
    RingScaleModSuccessReturn, RingSubModParams, RingSubModPayload, RingSubModReturn,
    RingSubModSuccessReturn, SignedAddParams, SignedAddPayload, SignedAddReturn,
    SignedAddSuccessReturn, SignedConjugateParams, SignedConjugatePayload, SignedConjugateReturn,
    SignedConjugateSuccessReturn, SignedNegacyclicMulParams, SignedNegacyclicMulPayload,
    SignedNegacyclicMulReturn, SignedNegacyclicMulSuccessReturn, SignedSubParams, SignedSubPayload,
    SignedSubReturn, SignedSubSuccessReturn,
};

pub(super) fn check_ring_match(
    expected: &PrimeRingDescriptor,
    actual: &PrimeRingDescriptor,
) -> Result<(), LatticeRingError> {
    if actual != expected {
        return Err(LatticeRingError::RingDescriptorMismatch {
            expected_degree: expected.degree(),
            expected_modulus: expected.modulus(),
            actual_degree: actual.degree(),
            actual_modulus: actual.modulus(),
        });
    }
    Ok(())
}

pub(super) fn check_degree_match(
    expected_degree: CyclotomicDegree,
    actual_degree: CyclotomicDegree,
) -> Result<(), LatticeRingError> {
    if actual_degree != expected_degree {
        return Err(LatticeRingError::DegreeMismatch {
            expected_degree,
            actual_degree,
        });
    }
    Ok(())
}

impl LatticeRingEngine {
    /// Constructs a stateless deterministic [`LatticeRingEngine`] backed by the fixed `4`-prime `60`-bit
    /// `Q_k ≡ 1 (mod 512)` CRT-NTT tables.
    #[must_use]
    pub fn new(_params: LatticeRingEngineConstructorParams) -> Self {
        let _ = super::ntt::crt_ntt_tables();
        Self { _private: () }
    }

    pub(super) fn add_mod_impl(
        params: RingAddModParams,
        payload: RingAddModPayload<'_>,
    ) -> RingAddModReturn {
        check_ring_match(&params.ring, payload.lhs.ring())?;
        check_ring_match(&params.ring, payload.rhs.ring())?;
        let modulus = params.ring.modulus();
        let mut coefficients = Vec::with_capacity(params.ring.degree().degree());
        for (&a, &b) in payload
            .lhs
            .coefficients()
            .iter()
            .zip(payload.rhs.coefficients().iter())
        {
            coefficients.push(ct_add_mod(a, b, modulus));
        }
        let sum = RingPolynomial::try_new(RingPolynomialConstructorParams {
            ring: params.ring,
            coefficients,
        })?;
        Ok(RingAddModSuccessReturn { sum })
    }

    pub(super) fn sub_mod_impl(
        params: RingSubModParams,
        payload: RingSubModPayload<'_>,
    ) -> RingSubModReturn {
        check_ring_match(&params.ring, payload.lhs.ring())?;
        check_ring_match(&params.ring, payload.rhs.ring())?;
        let modulus = params.ring.modulus();
        let mut coefficients = Vec::with_capacity(params.ring.degree().degree());
        for (&a, &b) in payload
            .lhs
            .coefficients()
            .iter()
            .zip(payload.rhs.coefficients().iter())
        {
            coefficients.push(ct_sub_mod(a, b, modulus));
        }
        let difference = RingPolynomial::try_new(RingPolynomialConstructorParams {
            ring: params.ring,
            coefficients,
        })?;
        Ok(RingSubModSuccessReturn { difference })
    }

    pub(super) fn neg_mod_impl(
        params: RingNegModParams,
        payload: RingNegModPayload<'_>,
    ) -> RingNegModReturn {
        check_ring_match(&params.ring, payload.polynomial.ring())?;
        let modulus = params.ring.modulus();
        let coefficients = payload
            .polynomial
            .coefficients()
            .iter()
            .map(|&c| ct_neg_mod(c, modulus))
            .collect();
        let negated = RingPolynomial::try_new(RingPolynomialConstructorParams {
            ring: params.ring,
            coefficients,
        })?;
        Ok(RingNegModSuccessReturn { negated })
    }

    pub(super) fn scale_mod_impl(
        params: RingScaleModParams,
        payload: RingScaleModPayload<'_>,
    ) -> RingScaleModReturn {
        check_ring_match(&params.ring, payload.polynomial.ring())?;
        let modulus = params.ring.modulus();
        if params.scalar >= modulus {
            return Err(LatticeRingError::ScalarExceedsModulus {
                modulus,
                actual_scalar: params.scalar,
            });
        }
        let coefficients = payload
            .polynomial
            .coefficients()
            .iter()
            .map(|&c| params.ring.mul_mod_ct(c, params.scalar))
            .collect();
        let scaled = RingPolynomial::try_new(RingPolynomialConstructorParams {
            ring: params.ring,
            coefficients,
        })?;
        Ok(RingScaleModSuccessReturn { scaled })
    }

    pub(super) fn conjugate_automorphism_impl(
        params: RingConjugateAutomorphismParams,
        payload: RingConjugateAutomorphismPayload<'_>,
    ) -> RingConjugateAutomorphismReturn {
        check_ring_match(&params.ring, payload.polynomial.ring())?;
        let modulus = params.ring.modulus();
        let src = payload.polynomial.coefficients();
        let d = src.len();
        let mut coefficients = Vec::with_capacity(d);
        if let Some(&c0) = src.first() {
            coefficients.push(c0);
        }
        let mut i: usize = 1;
        while i < d {
            let rev_idx = d.saturating_sub(i);
            let rev_val = src.get(rev_idx).copied().unwrap_or(0);
            coefficients.push(ct_neg_mod(rev_val, modulus));
            i = i.saturating_add(1);
        }
        let conjugated = RingPolynomial::try_new(RingPolynomialConstructorParams {
            ring: params.ring,
            coefficients,
        })?;
        Ok(RingConjugateAutomorphismSuccessReturn { conjugated })
    }

    pub(super) fn embed_signed_impl(
        params: EmbedSignedParams,
        payload: EmbedSignedPayload<'_>,
    ) -> EmbedSignedReturn {
        check_degree_match(params.ring.degree(), payload.polynomial.degree())?;
        let modulus = params.ring.modulus();
        let coefficients = payload
            .polynomial
            .coefficients()
            .iter()
            .map(|&c| {
                let sign_bit = u64::from_ne_bytes(c.to_ne_bytes()).wrapping_shr(63);
                let is_neg = Choice::from(u8::try_from(sign_bit).unwrap_or(0));
                let rem = params.ring.reduce_u64_ct(c.unsigned_abs());
                let neg_rem = ct_neg_mod(rem, modulus);
                u64::conditional_select(&rem, &neg_rem, is_neg)
            })
            .collect();
        let polynomial = RingPolynomial::try_new(RingPolynomialConstructorParams {
            ring: params.ring,
            coefficients,
        })?;
        Ok(EmbedSignedSuccessReturn { polynomial })
    }

    pub(super) fn center_lift_impl(
        params: CenterLiftParams,
        payload: CenterLiftPayload<'_>,
    ) -> CenterLiftReturn {
        check_ring_match(&params.ring, payload.polynomial.ring())?;
        let modulus = params.ring.modulus();
        let half_p = modulus.wrapping_shr(1);
        let p_i64 = i64::try_from(modulus).unwrap_or(i64::MAX);
        let coefficients = payload
            .polynomial
            .coefficients()
            .iter()
            .map(|&c| {
                let (_, borrow) = half_p.overflowing_sub(c);
                let gt_half = Choice::from(u8::from(borrow));
                let c_i64 = i64::try_from(c).unwrap_or(0);
                let shifted = c_i64.wrapping_sub(p_i64);
                i64::conditional_select(&c_i64, &shifted, gt_half)
            })
            .collect();
        let centered = SignedPolynomial::try_new(SignedPolynomialConstructorParams {
            degree: params.ring.degree(),
            coefficients,
        })?;
        Ok(CenterLiftSuccessReturn { centered })
    }

    pub(super) fn signed_add_impl(
        params: SignedAddParams,
        payload: SignedAddPayload<'_>,
    ) -> SignedAddReturn {
        check_degree_match(params.degree, payload.lhs.degree())?;
        check_degree_match(params.degree, payload.rhs.degree())?;
        let mut coefficients = Vec::with_capacity(params.degree.degree());
        for (index, (&a, &b)) in payload
            .lhs
            .coefficients()
            .iter()
            .zip(payload.rhs.coefficients().iter())
            .enumerate()
        {
            match a.checked_add(b) {
                Some(sum) if sum != i64::MIN => coefficients.push(sum),
                Some(_) | None => {
                    return Err(LatticeRingError::SignedArithmeticOverflow {
                        operation: SignedRingOperation::Add,
                        index,
                    });
                }
            }
        }
        let sum = SignedPolynomial::try_new(SignedPolynomialConstructorParams {
            degree: params.degree,
            coefficients,
        })?;
        Ok(SignedAddSuccessReturn { sum })
    }

    pub(super) fn signed_sub_impl(
        params: SignedSubParams,
        payload: SignedSubPayload<'_>,
    ) -> SignedSubReturn {
        check_degree_match(params.degree, payload.lhs.degree())?;
        check_degree_match(params.degree, payload.rhs.degree())?;
        let mut coefficients = Vec::with_capacity(params.degree.degree());
        for (index, (&a, &b)) in payload
            .lhs
            .coefficients()
            .iter()
            .zip(payload.rhs.coefficients().iter())
            .enumerate()
        {
            match a.checked_sub(b) {
                Some(diff) if diff != i64::MIN => coefficients.push(diff),
                Some(_) | None => {
                    return Err(LatticeRingError::SignedArithmeticOverflow {
                        operation: SignedRingOperation::Sub,
                        index,
                    });
                }
            }
        }
        let difference = SignedPolynomial::try_new(SignedPolynomialConstructorParams {
            degree: params.degree,
            coefficients,
        })?;
        Ok(SignedSubSuccessReturn { difference })
    }

    pub(super) fn signed_conjugate_impl(
        params: SignedConjugateParams,
        payload: SignedConjugatePayload<'_>,
    ) -> SignedConjugateReturn {
        check_degree_match(params.degree, payload.polynomial.degree())?;
        let src = payload.polynomial.coefficients();
        let d = src.len();
        let mut coefficients = Vec::with_capacity(d);
        if let Some(&c0) = src.first() {
            coefficients.push(c0);
        }
        let mut i: usize = 1;
        while i < d {
            let rev_idx = d.saturating_sub(i);
            let rev_val = src.get(rev_idx).copied().unwrap_or(0);
            let neg_val =
                rev_val
                    .checked_neg()
                    .ok_or(LatticeRingError::SignedArithmeticOverflow {
                        operation: SignedRingOperation::Sub,
                        index: i,
                    })?;
            coefficients.push(neg_val);
            i = i.saturating_add(1);
        }
        let conjugated = SignedPolynomial::try_new(SignedPolynomialConstructorParams {
            degree: params.degree,
            coefficients,
        })?;
        Ok(SignedConjugateSuccessReturn { conjugated })
    }

    pub(super) fn signed_negacyclic_mul_impl(
        params: SignedNegacyclicMulParams,
        payload: SignedNegacyclicMulPayload<'_>,
    ) -> SignedNegacyclicMulReturn {
        check_degree_match(params.degree, payload.lhs.degree())?;
        check_degree_match(params.degree, payload.rhs.degree())?;
        let d = params.degree.degree();
        let a_slice = payload.lhs.coefficients();
        let b_slice = payload.rhs.coefficients();
        let mut coefficients = Vec::with_capacity(d);

        let mut index: usize = 0;
        while index < d {
            let mut acc: i128 = 0;
            let mut j: usize = 0;
            while j <= index {
                let k = index.saturating_sub(j);
                let a_val = i128::from(a_slice.get(j).copied().unwrap_or(0));
                let b_val = i128::from(b_slice.get(k).copied().unwrap_or(0));
                let term =
                    a_val
                        .checked_mul(b_val)
                        .ok_or(LatticeRingError::SignedArithmeticOverflow {
                            operation: SignedRingOperation::NegacyclicMul,
                            index,
                        })?;
                acc = acc
                    .checked_add(term)
                    .ok_or(LatticeRingError::SignedArithmeticOverflow {
                        operation: SignedRingOperation::NegacyclicMul,
                        index,
                    })?;
                j = j.saturating_add(1);
            }
            let mut j_wrap = index.saturating_add(1);
            while j_wrap < d {
                let k = d.saturating_add(index).saturating_sub(j_wrap);
                let a_val = i128::from(a_slice.get(j_wrap).copied().unwrap_or(0));
                let b_val = i128::from(b_slice.get(k).copied().unwrap_or(0));
                let term =
                    a_val
                        .checked_mul(b_val)
                        .ok_or(LatticeRingError::SignedArithmeticOverflow {
                            operation: SignedRingOperation::NegacyclicMul,
                            index,
                        })?;
                acc = acc
                    .checked_sub(term)
                    .ok_or(LatticeRingError::SignedArithmeticOverflow {
                        operation: SignedRingOperation::NegacyclicMul,
                        index,
                    })?;
                j_wrap = j_wrap.saturating_add(1);
            }
            match i64::try_from(acc) {
                Ok(narrowed) if narrowed != i64::MIN => coefficients.push(narrowed),
                Ok(_) | Err(_) => {
                    return Err(LatticeRingError::SignedArithmeticOverflow {
                        operation: SignedRingOperation::NegacyclicMul,
                        index,
                    });
                }
            }
            index = index.saturating_add(1);
        }

        let product = SignedPolynomial::try_new(SignedPolynomialConstructorParams {
            degree: params.degree,
            coefficients,
        })?;
        Ok(SignedNegacyclicMulSuccessReturn { product })
    }
}
