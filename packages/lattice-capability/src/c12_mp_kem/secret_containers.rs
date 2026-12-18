//! Zeroize-on-drop secret constructors, diagnostic redaction, `Drop` scrubbing, and `test-support` constant-time
//! equality for [`super::C12MpIssuanceSecret`], [`super::C12MpCredential`], [`super::C12MpEvaluatedInvariants`], and
//! [`super::C12MpReconstructedCredential`].

use std::fmt::{Debug, Display, Formatter};

use protocol_products::credential_forms::{CredentialForm, IdentityScope};
use subtle::{Choice, ConstantTimeEq};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::mp12_trapdoor::{Mp12HintColumnKind, Mp12TrapdoorSecret};
use crate::ntt_ring::{CyclotomicDegree, SignedPolynomial};

use super::interface::{
    C12MpComponentKind, C12MpCredential, C12MpCredentialConstructorParams,
    C12MpCredentialTryNewReturn, C12MpEvaluatedInvariants, C12MpIssuanceSecret,
    C12MpIssuanceSecretConstructorParams, C12MpIssuanceSecretTryNewReturn, C12MpKemError,
    C12MpParameterDescriptor,
};

pub(super) fn ct_eq_signed_poly(lhs: &SignedPolynomial, rhs: &SignedPolynomial) -> Choice {
    let deg_eq = lhs.degree().degree().ct_eq(&rhs.degree().degree());
    let l_c = lhs.coefficients();
    let r_c = rhs.coefficients();
    let min_len = l_c.len().min(r_c.len());
    let mut acc = l_c.len().ct_eq(&r_c.len());
    for (a, b) in l_c.iter().take(min_len).zip(r_c.iter().take(min_len)) {
        acc &= a.ct_eq(b);
    }
    deg_eq & acc
}

pub(super) fn ct_eq_signed_poly_slice(
    lhs: &[SignedPolynomial],
    rhs: &[SignedPolynomial],
) -> Choice {
    let min_len = lhs.len().min(rhs.len());
    let mut acc = lhs.len().ct_eq(&rhs.len());
    for (lp, rp) in lhs.iter().take(min_len).zip(rhs.iter().take(min_len)) {
        acc &= ct_eq_signed_poly(lp, rp);
    }
    acc
}

pub(super) fn is_signed_poly_all_zero_ct(poly: &SignedPolynomial) -> Choice {
    let mut non_zero = Choice::from(0_u8);
    for &c in poly.coefficients() {
        non_zero |= !c.ct_eq(&0_i64);
    }
    !non_zero
}

pub(super) fn is_signed_vec_all_zero_ct(polys: &[SignedPolynomial]) -> Choice {
    let mut all_zero = Choice::from(1_u8);
    for poly in polys {
        all_zero &= is_signed_poly_all_zero_ct(poly);
    }
    all_zero
}

pub(super) fn max_abs_exceeds_ct(poly: &SignedPolynomial, max_bound: u64) -> Choice {
    let mut exceeds = Choice::from(0_u8);
    for &c in poly.coefficients() {
        let abs_val = c.unsigned_abs();
        let (_, borrow) = max_bound.overflowing_sub(abs_val);
        exceeds |= Choice::from(u8::from(borrow));
    }
    exceeds
}

impl Debug for C12MpIssuanceSecretConstructorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("C12MpIssuanceSecretConstructorParams")
            .field("credential_form", &self.descriptor.credential_form())
            .finish_non_exhaustive()
    }
}

impl C12MpIssuanceSecret {
    /// Validates `trapdoor` descriptor and distribution alignment with `params.descriptor`.
    pub fn try_new(
        params: C12MpIssuanceSecretConstructorParams,
    ) -> C12MpIssuanceSecretTryNewReturn {
        if params.trapdoor.descriptor() != params.descriptor.gadget_descriptor()
            || *params.trapdoor.distribution() != params.descriptor.trapdoor_distribution()
        {
            drop(params.trapdoor);
            return Err(C12MpKemError::ParameterDescriptorMismatch);
        }
        Ok(Self {
            descriptor: params.descriptor,
            trapdoor: params.trapdoor,
        })
    }

    /// Borrows the validated [`C12MpParameterDescriptor`].
    #[must_use]
    pub const fn descriptor(&self) -> &C12MpParameterDescriptor {
        &self.descriptor
    }

    /// Projects the [`CredentialForm`] bound to this issuance secret.
    #[must_use]
    pub const fn credential_form(&self) -> CredentialForm {
        self.descriptor.credential_form()
    }

    /// Projects the [`IdentityScope`] bound to this issuance secret.
    #[must_use]
    pub const fn identity_scope(&self) -> IdentityScope {
        self.descriptor.identity_scope()
    }

    /// Borrows the private `[MP12]` [`Mp12TrapdoorSecret`] (`T_0`).
    #[must_use]
    pub const fn trapdoor(&self) -> &Mp12TrapdoorSecret {
        &self.trapdoor
    }
}

impl Debug for C12MpIssuanceSecret {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("C12MpIssuanceSecret")
            .field("credential_form", &self.credential_form().name())
            .field("identity_scope", &self.identity_scope().name())
            .finish()
    }
}

impl Display for C12MpIssuanceSecret {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "C12MpIssuanceSecret(form={}, scope={}, <redacted>)",
            self.credential_form().name(),
            self.identity_scope().name()
        )
    }
}

impl ZeroizeOnDrop for C12MpIssuanceSecret {}

#[cfg(any(test, feature = "test-support"))]
impl ConstantTimeEq for C12MpIssuanceSecret {
    fn ct_eq(&self, other: &Self) -> Choice {
        let desc_eq = Choice::from(u8::from(self.descriptor == other.descriptor));
        desc_eq & self.trapdoor.ct_eq(&other.trapdoor)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for C12MpIssuanceSecret {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for C12MpIssuanceSecret {}

impl Debug for C12MpCredentialConstructorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("C12MpCredentialConstructorParams")
            .field("credential_form", &self.descriptor.credential_form())
            .field("polynomial_count", &self.e_rest.len())
            .finish_non_exhaustive()
    }
}

impl C12MpCredential {
    /// Validates `e_rest.len() == μ - ν`, `Primary256` degree, and non-zero content, scrubbing `e_rest` on refusal.
    pub fn try_new(mut params: C12MpCredentialConstructorParams) -> C12MpCredentialTryNewReturn {
        let gad = params.descriptor.gadget_descriptor();
        let expected_count = gad.extended_columns().saturating_sub(gad.module_rank());
        let actual_count = params.e_rest.len();
        if actual_count != expected_count {
            params.e_rest.clear();
            return Err(C12MpKemError::PolynomialCountMismatch {
                component: C12MpComponentKind::CredentialERest,
                expected_count,
                actual_count,
            });
        }
        for poly in &params.e_rest {
            if poly.degree() != CyclotomicDegree::Primary256 {
                let actual_degree = poly.degree();
                params.e_rest.clear();
                return Err(C12MpKemError::Primary256DegreeRequired { actual_degree });
            }
        }
        if bool::from(is_signed_vec_all_zero_ct(&params.e_rest)) {
            params.e_rest.clear();
            return Err(C12MpKemError::ZeroComponentMaterial {
                component: C12MpComponentKind::CredentialERest,
            });
        }
        Ok(Self {
            descriptor: params.descriptor,
            e_rest: params.e_rest,
        })
    }

    /// Borrows the validated [`C12MpParameterDescriptor`].
    #[must_use]
    pub const fn descriptor(&self) -> &C12MpParameterDescriptor {
        &self.descriptor
    }

    /// Borrows the `μ - ν` non-identity credential polynomials `(a_tail, b_1, b_2)`.
    #[must_use]
    pub fn e_rest(&self) -> &[SignedPolynomial] {
        &self.e_rest
    }

    /// Borrows the `μ_0 - ν` non-identity base polynomials `a_tail`.
    #[must_use]
    pub fn a_tail(&self) -> &[SignedPolynomial] {
        let gad = self.descriptor.gadget_descriptor();
        let tail_len = gad.base_columns().saturating_sub(gad.module_rank());
        self.e_rest.get(..tail_len).unwrap_or(&[])
    }

    /// Borrows the first hint polynomial `b_1 ∈ R`.
    #[must_use]
    pub fn b1(&self) -> &SignedPolynomial {
        let gad = self.descriptor.gadget_descriptor();
        let idx = gad.base_columns().saturating_sub(gad.module_rank());
        &self.e_rest[idx]
    }

    /// Borrows the second hint polynomial `b_2 ∈ R`.
    #[must_use]
    pub fn b2(&self) -> &SignedPolynomial {
        let gad = self.descriptor.gadget_descriptor();
        let idx = gad
            .base_columns()
            .saturating_sub(gad.module_rank())
            .saturating_add(1);
        &self.e_rest[idx]
    }
}

impl Debug for C12MpCredential {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("C12MpCredential")
            .field("credential_form", &self.descriptor.credential_form().name())
            .field("e_rest_len", &self.e_rest.len())
            .finish()
    }
}

impl Display for C12MpCredential {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "C12MpCredential(form={}, polys={}, <redacted>)",
            self.descriptor.credential_form().name(),
            self.e_rest.len()
        )
    }
}

impl Drop for C12MpCredential {
    fn drop(&mut self) {
        self.e_rest.clear();
        #[cfg(test)]
        super::test::record_scrubbed_secret_drop(self.e_rest.len());
    }
}

impl ZeroizeOnDrop for C12MpCredential {}

#[cfg(any(test, feature = "test-support"))]
impl ConstantTimeEq for C12MpCredential {
    fn ct_eq(&self, other: &Self) -> Choice {
        let desc_eq = Choice::from(u8::from(self.descriptor == other.descriptor));
        desc_eq & ct_eq_signed_poly_slice(&self.e_rest, &other.e_rest)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for C12MpCredential {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for C12MpCredential {}

impl C12MpEvaluatedInvariants {
    /// Projects the closed [`Mp12HintColumnKind`] corresponding to this invariant evaluation arm.
    #[must_use]
    pub const fn hint_kind(&self) -> Mp12HintColumnKind {
        match self {
            Self::ErasedRz { .. } => Mp12HintColumnKind::ErasedRzLinearHint,
            Self::PlantedBezout { .. } => Mp12HintColumnKind::PlantedBezoutHint,
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(super) fn ct_eq_invariants(&self, other: &Self) -> Choice {
        match (self, other) {
            (
                Self::ErasedRz {
                    phi1: l_phi1,
                    phi2: l_phi2,
                    b1_l2_squared: l_b1,
                    phi1_l2_squared: l_p1_sq,
                    phi2_l2_squared: l_p2_sq,
                },
                Self::ErasedRz {
                    phi1: r_phi1,
                    phi2: r_phi2,
                    b1_l2_squared: r_b1,
                    phi1_l2_squared: r_p1_sq,
                    phi2_l2_squared: r_p2_sq,
                },
            ) => {
                ct_eq_signed_poly_slice(l_phi1, r_phi1)
                    & ct_eq_signed_poly(l_phi2, r_phi2)
                    & l_b1.ct_eq(r_b1)
                    & l_p1_sq.ct_eq(r_p1_sq)
                    & l_p2_sq.ct_eq(r_p2_sq)
            }
            (
                Self::PlantedBezout {
                    w_perp: l_w,
                    w_perp_l2_squared: l_w_sq,
                },
                Self::PlantedBezout {
                    w_perp: r_w,
                    w_perp_l2_squared: r_w_sq,
                },
            ) => ct_eq_signed_poly_slice(l_w, r_w) & l_w_sq.ct_eq(r_w_sq),
            (Self::ErasedRz { .. }, Self::PlantedBezout { .. })
            | (Self::PlantedBezout { .. }, Self::ErasedRz { .. }) => Choice::from(0_u8),
        }
    }
}

impl Debug for C12MpEvaluatedInvariants {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ErasedRz { phi1, .. } => f
                .debug_struct("C12MpEvaluatedInvariants::ErasedRz")
                .field("phi1_len", &phi1.len())
                .finish(),
            Self::PlantedBezout { w_perp, .. } => f
                .debug_struct("C12MpEvaluatedInvariants::PlantedBezout")
                .field("w_perp_len", &w_perp.len())
                .finish(),
        }
    }
}

impl Display for C12MpEvaluatedInvariants {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "C12MpEvaluatedInvariants(kind={}, <redacted>)",
            self.hint_kind().name()
        )
    }
}

impl Drop for C12MpEvaluatedInvariants {
    fn drop(&mut self) {
        let remaining = match self {
            Self::ErasedRz {
                phi1,
                b1_l2_squared,
                phi1_l2_squared,
                phi2_l2_squared,
                ..
            } => {
                phi1.clear();
                b1_l2_squared.zeroize();
                phi1_l2_squared.zeroize();
                phi2_l2_squared.zeroize();
                phi1.len()
            }
            Self::PlantedBezout {
                w_perp,
                w_perp_l2_squared,
            } => {
                w_perp.clear();
                w_perp_l2_squared.zeroize();
                w_perp.len()
            }
        };
        #[cfg(test)]
        super::test::record_scrubbed_secret_drop(remaining);
        let _ = remaining;
    }
}

impl ZeroizeOnDrop for C12MpEvaluatedInvariants {}

#[cfg(any(test, feature = "test-support"))]
impl ConstantTimeEq for C12MpEvaluatedInvariants {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.ct_eq_invariants(other)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for C12MpEvaluatedInvariants {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for C12MpEvaluatedInvariants {}
