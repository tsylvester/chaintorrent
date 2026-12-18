//! Zeroize-on-drop constructor, diagnostic redaction, `Drop` scrubbing, and `test-support` constant-time equality
//! for [`super::C12MpReconstructedCredential`].

use std::fmt::{Debug, Display, Formatter};

#[cfg(any(test, feature = "test-support"))]
use subtle::{Choice, ConstantTimeEq};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::ntt_ring::{CyclotomicDegree, SignedPolynomial};

use super::interface::{
    C12MpComponentKind, C12MpEvaluatedInvariants, C12MpKemError, C12MpParameterDescriptor,
    C12MpReconstructedCredential, C12MpReconstructedCredentialConstructorParams,
    C12MpReconstructedCredentialTryNewReturn,
};
#[cfg(any(test, feature = "test-support"))]
use super::secret_containers::ct_eq_signed_poly_slice;
use super::secret_containers::is_signed_vec_all_zero_ct;

impl Debug for C12MpReconstructedCredentialConstructorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("C12MpReconstructedCredentialConstructorParams")
            .field("credential_form", &self.descriptor.credential_form())
            .field("full_e_len", &self.full_e.len())
            .finish_non_exhaustive()
    }
}

fn scrub_reconstructed_params(params: &mut C12MpReconstructedCredentialConstructorParams) {
    params.full_e.clear();
    params.a_head_linf.zeroize();
    params.credential_linf.zeroize();
    params.credential_l2_squared.zeroize();
}

impl C12MpReconstructedCredential {
    /// Validates `full_e.len() == μ`, `Primary256` degree, non-zero `e_rest`, and invariant hint-kind/arity alignment,
    /// scrubbing all buffers on refusal.
    pub fn try_new(
        mut params: C12MpReconstructedCredentialConstructorParams,
    ) -> C12MpReconstructedCredentialTryNewReturn {
        let gad = params.descriptor.gadget_descriptor();
        let mu = gad.extended_columns();
        let mu0 = gad.base_columns();
        let nu = gad.module_rank();
        let actual_count = params.full_e.len();
        if actual_count != mu {
            scrub_reconstructed_params(&mut params);
            return Err(C12MpKemError::PolynomialCountMismatch {
                component: C12MpComponentKind::CredentialERest,
                expected_count: mu,
                actual_count,
            });
        }
        for poly in &params.full_e {
            if poly.degree() != CyclotomicDegree::Primary256 {
                let actual_degree = poly.degree();
                scrub_reconstructed_params(&mut params);
                return Err(C12MpKemError::Primary256DegreeRequired { actual_degree });
            }
        }
        let e_rest_slice = params.full_e.get(nu..).unwrap_or(&[]);
        if bool::from(is_signed_vec_all_zero_ct(e_rest_slice)) {
            scrub_reconstructed_params(&mut params);
            return Err(C12MpKemError::ZeroComponentMaterial {
                component: C12MpComponentKind::CredentialERest,
            });
        }
        let actual_hint = params.evaluated_invariants.hint_kind();
        let expected_hint = params.descriptor.hint_kind();
        if actual_hint != expected_hint {
            scrub_reconstructed_params(&mut params);
            return Err(C12MpKemError::HintKindMismatch {
                expected_kind: expected_hint,
                actual_kind: actual_hint,
            });
        }
        match &params.evaluated_invariants {
            C12MpEvaluatedInvariants::ErasedRz { phi1, phi2, .. } => {
                let phi1_len = phi1.len();
                if phi1_len != mu0 {
                    scrub_reconstructed_params(&mut params);
                    return Err(C12MpKemError::PolynomialCountMismatch {
                        component: C12MpComponentKind::PublicHintZPub,
                        expected_count: mu0,
                        actual_count: phi1_len,
                    });
                }
                for poly in phi1 {
                    if poly.degree() != CyclotomicDegree::Primary256 {
                        let actual_degree = poly.degree();
                        scrub_reconstructed_params(&mut params);
                        return Err(C12MpKemError::Primary256DegreeRequired { actual_degree });
                    }
                }
                if phi2.degree() != CyclotomicDegree::Primary256 {
                    let actual_degree = phi2.degree();
                    scrub_reconstructed_params(&mut params);
                    return Err(C12MpKemError::Primary256DegreeRequired { actual_degree });
                }
            }
            C12MpEvaluatedInvariants::PlantedBezout { w_perp, .. } => {
                let w_len = w_perp.len();
                if w_len != mu {
                    scrub_reconstructed_params(&mut params);
                    return Err(C12MpKemError::PolynomialCountMismatch {
                        component: C12MpComponentKind::PublicHintZPub,
                        expected_count: mu,
                        actual_count: w_len,
                    });
                }
                for poly in w_perp {
                    if poly.degree() != CyclotomicDegree::Primary256 {
                        let actual_degree = poly.degree();
                        scrub_reconstructed_params(&mut params);
                        return Err(C12MpKemError::Primary256DegreeRequired { actual_degree });
                    }
                }
            }
        }

        Ok(Self {
            descriptor: params.descriptor,
            full_e: params.full_e,
            evaluated_invariants: params.evaluated_invariants,
            a_head_linf: params.a_head_linf,
            credential_linf: params.credential_linf,
            credential_l2_squared: params.credential_l2_squared,
        })
    }

    /// Borrows the validated [`C12MpParameterDescriptor`].
    #[must_use]
    pub const fn descriptor(&self) -> &C12MpParameterDescriptor {
        &self.descriptor
    }

    /// Borrows the full `μ`-polynomial credential `e = (a_head, a_tail, b_1, b_2)`.
    #[must_use]
    pub fn full_e(&self) -> &[SignedPolynomial] {
        &self.full_e
    }

    /// Borrows the `ν` reconstructed identity-prefix polynomials `a_head`.
    #[must_use]
    pub fn a_head(&self) -> &[SignedPolynomial] {
        let nu = self.descriptor.gadget_descriptor().module_rank();
        self.full_e.get(..nu).unwrap_or(&[])
    }

    /// Borrows the `μ_0 - ν` non-identity base polynomials `a_tail`.
    #[must_use]
    pub fn a_tail(&self) -> &[SignedPolynomial] {
        let gad = self.descriptor.gadget_descriptor();
        self.full_e
            .get(gad.module_rank()..gad.base_columns())
            .unwrap_or(&[])
    }

    /// Borrows the `μ - ν` non-identity polynomials `e_rest = (a_tail, b_1, b_2)`.
    #[must_use]
    pub fn e_rest(&self) -> &[SignedPolynomial] {
        let nu = self.descriptor.gadget_descriptor().module_rank();
        self.full_e.get(nu..).unwrap_or(&[])
    }

    /// Borrows `b_1 ∈ R`.
    #[must_use]
    pub fn b1(&self) -> &SignedPolynomial {
        let mu0 = self.descriptor.gadget_descriptor().base_columns();
        &self.full_e[mu0]
    }

    /// Borrows `b_2 ∈ R`.
    #[must_use]
    pub fn b2(&self) -> &SignedPolynomial {
        let idx = self
            .descriptor
            .gadget_descriptor()
            .base_columns()
            .saturating_add(1);
        &self.full_e[idx]
    }

    /// Borrows the evaluated exact `∞`-hop integer invariants.
    #[must_use]
    pub const fn evaluated_invariants(&self) -> &C12MpEvaluatedInvariants {
        &self.evaluated_invariants
    }

    /// Returns the infinity norm `‖a_head‖_∞`.
    #[must_use]
    pub const fn a_head_linf(&self) -> u64 {
        self.a_head_linf
    }

    /// Returns the full-credential infinity norm `‖e‖_∞`.
    #[must_use]
    pub const fn credential_linf(&self) -> u64 {
        self.credential_linf
    }

    /// Returns the full-credential squared Euclidean norm `‖e‖_2^2`.
    #[must_use]
    pub const fn credential_l2_squared(&self) -> u128 {
        self.credential_l2_squared
    }
}

impl Debug for C12MpReconstructedCredential {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("C12MpReconstructedCredential")
            .field("credential_form", &self.descriptor.credential_form().name())
            .field("full_e_len", &self.full_e.len())
            .finish()
    }
}

impl Display for C12MpReconstructedCredential {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "C12MpReconstructedCredential(form={}, polys={}, <redacted>)",
            self.descriptor.credential_form().name(),
            self.full_e.len()
        )
    }
}

impl Drop for C12MpReconstructedCredential {
    fn drop(&mut self) {
        self.full_e.clear();
        self.a_head_linf.zeroize();
        self.credential_linf.zeroize();
        self.credential_l2_squared.zeroize();
        #[cfg(test)]
        super::test::record_scrubbed_secret_drop(self.full_e.len());
    }
}

impl ZeroizeOnDrop for C12MpReconstructedCredential {}

#[cfg(any(test, feature = "test-support"))]
impl ConstantTimeEq for C12MpReconstructedCredential {
    fn ct_eq(&self, other: &Self) -> Choice {
        let desc_eq = Choice::from(u8::from(self.descriptor == other.descriptor));
        desc_eq
            & ct_eq_signed_poly_slice(&self.full_e, &other.full_e)
            & self
                .evaluated_invariants
                .ct_eq_invariants(&other.evaluated_invariants)
            & self.a_head_linf.ct_eq(&other.a_head_linf)
            & self.credential_linf.ct_eq(&other.credential_linf)
            & self
                .credential_l2_squared
                .ct_eq(&other.credential_l2_squared)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for C12MpReconstructedCredential {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for C12MpReconstructedCredential {}
