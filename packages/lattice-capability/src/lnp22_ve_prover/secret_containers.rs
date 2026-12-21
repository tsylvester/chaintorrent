//! Redacted zeroize-on-drop secret delivery witness [`super::Lnp22VeDeliveryWitness`] and pre-effect move-recovery
//! carriers [`super::RecoveredLnp22VeProvingInputs`] and [`super::Lnp22VeSingleUseProvingError`].

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use protocol_products::credential_forms::WitnessOrigin;
use subtle::{Choice, ConstantTimeEq};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::discrete_gaussian::CBD2_ABS_BOUND;
use crate::ntt_ring::{
    CyclotomicDegree, RING_DEGREE_PRIMARY, SignedPolynomial, SignedPolynomialConstructorParams,
};

use super::interface::{Lnp22VeParameterSet, Lnp22VeProverError};
use super::interface_containers::{
    Lnp22VeDeliveryWitness, Lnp22VeDeliveryWitnessConstructorParams,
    Lnp22VeDeliveryWitnessTryNewReturn, Lnp22VeSingleUseProvingError,
    Lnp22VeSingleUseProvingErrorConstructorParams, Lnp22VeSingleUseProvingErrorData,
    RecoveredLnp22VeProvingInputs,
};

/// Overwrites `poly` with an all-zero polynomial and drops the previous backing allocation.
pub(super) fn scrub_signed_polynomial(poly: &mut SignedPolynomial) {
    let degree = poly.degree();
    let d = degree.degree();
    let mut zero_coeffs = vec![0_i64; d];
    if let Ok(zero_poly) = SignedPolynomial::try_new(SignedPolynomialConstructorParams {
        degree,
        coefficients: zero_coeffs.clone(),
    }) {
        *poly = zero_poly;
    }
    zero_coeffs.as_mut_slice().zeroize();
}

/// Scrubs and clears every [`SignedPolynomial`] in `polys`.
pub(super) fn scrub_signed_polynomial_vec(polys: &mut Vec<SignedPolynomial>) {
    for poly in polys.iter_mut() {
        scrub_signed_polynomial(poly);
    }
    polys.clear();
}

/// Constant-time check returning `Choice(1)` iff every coefficient across `polys` is `0`.
pub(super) fn ct_is_all_zero_signed_polys(polys: &[SignedPolynomial]) -> Choice {
    let mut acc: u64 = 0;
    for poly in polys {
        for &c in poly.coefficients() {
            acc |= c.unsigned_abs();
        }
    }
    acc.ct_eq(&0_u64)
}

/// Constant-time check returning `Choice(1)` iff every coefficient across `polys` satisfies `|c| <= max_abs`.
pub(super) fn ct_check_abs_bound(polys: &[SignedPolynomial], max_abs: u64) -> Choice {
    let mut bad: u8 = 0;
    for poly in polys {
        for &c in poly.coefficients() {
            let mag = c.unsigned_abs();
            let (_, borrow) = max_abs.overflowing_sub(mag);
            bad |= u8::from(borrow);
        }
    }
    bad.ct_eq(&0_u8)
}

/// Constant-time check returning `Choice(1)` iff every coefficient across `polys` lies in `{0, 1}`.
fn ct_check_binary_polys(polys: &[SignedPolynomial]) -> Choice {
    let mut bad: u64 = 0;
    for poly in polys {
        for &c in poly.coefficients() {
            let u = u64::from_ne_bytes(c.to_ne_bytes());
            bad |= u & (!1_u64);
        }
    }
    bad.ct_eq(&0_u64)
}

/// Constant-time check returning `Choice(1)` iff `s_eph == b_pos - b_neg` and `b_pos * b_neg == 0` across all coordinates.
fn ct_check_ternary_split(
    b_pos: &[SignedPolynomial],
    b_neg: &[SignedPolynomial],
    s_eph: &[SignedPolynomial],
) -> Choice {
    if b_pos.len() != b_neg.len() || b_pos.len() != s_eph.len() {
        return Choice::from(0_u8);
    }
    let mut diff_acc: u64 = 0;
    for ((p, n), s) in b_pos.iter().zip(b_neg.iter()).zip(s_eph.iter()) {
        for ((&cp, &cn), &cs) in p
            .coefficients()
            .iter()
            .zip(n.coefficients().iter())
            .zip(s.coefficients().iter())
        {
            let diff = cp.wrapping_sub(cn);
            diff_acc |= u64::from_ne_bytes((diff ^ cs).to_ne_bytes());
            diff_acc |= u64::from_ne_bytes((cp & cn).to_ne_bytes());
        }
    }
    diff_acc.ct_eq(&0_u64)
}

/// Validates degree and arity of `polys`, scrubbing nothing on borrow.
fn check_witness_vec_shape(
    polys: &[SignedPolynomial],
    expected_len: usize,
) -> Result<(), Lnp22VeProverError> {
    if polys.len() != expected_len {
        return Err(Lnp22VeProverError::VectorLengthMismatch {
            expected_length: expected_len,
            actual_length: polys.len(),
        });
    }
    for poly in polys {
        if poly.degree() != CyclotomicDegree::Primary256
            || poly.coefficients().len() != RING_DEGREE_PRIMARY
        {
            return Err(Lnp22VeProverError::PolynomialDegreeMismatch {
                expected_degree: CyclotomicDegree::Primary256,
                actual_degree: poly.degree(),
            });
        }
    }
    Ok(())
}

/// Scrubs all polynomial buffers inside `params` before returning an error from [`Lnp22VeDeliveryWitness::try_new`].
fn scrub_witness_params(params: &mut Lnp22VeDeliveryWitnessConstructorParams) {
    scrub_signed_polynomial_vec(&mut params.a_head);
    scrub_signed_polynomial_vec(&mut params.e_rest);
    if let Some(mut r) = params.coset_perturbation_r.take() {
        scrub_signed_polynomial(&mut r);
    }
    scrub_signed_polynomial_vec(&mut params.b_eph_pos);
    scrub_signed_polynomial_vec(&mut params.b_eph_neg);
    scrub_signed_polynomial_vec(&mut params.s_eph);
    scrub_signed_polynomial_vec(&mut params.r_kem_0);
    scrub_signed_polynomial_vec(&mut params.e_kem_0);
    scrub_signed_polynomial(&mut params.e_kem_1);
    scrub_signed_polynomial_vec(&mut params.e_str);
}

impl Lnp22VeDeliveryWitness {
    /// Validates witness arities, `Primary256` degrees, `WitnessOrigin` vs `coset_perturbation_r` alignment, and
    /// constant-time `L_∞` / binary / `CBD_2` bounds, scrubbing all secret polynomials in place if any check fails.
    pub fn try_new(
        mut params: Lnp22VeDeliveryWitnessConstructorParams,
    ) -> Lnp22VeDeliveryWitnessTryNewReturn {
        let validation: Result<(), Lnp22VeProverError> = (|| {
            let nu = params.parameter_set.module_rank();
            let erest_len = params.parameter_set.e_rest_len();
            let nu_env = params.parameter_set.nu_env();
            let bounds = params.parameter_set.norm_bounds();

            check_witness_vec_shape(&params.a_head, nu)?;
            check_witness_vec_shape(&params.e_rest, erest_len)?;
            check_witness_vec_shape(&params.b_eph_pos, nu_env)?;
            check_witness_vec_shape(&params.b_eph_neg, nu_env)?;
            check_witness_vec_shape(&params.s_eph, nu_env)?;
            check_witness_vec_shape(&params.r_kem_0, nu_env)?;
            check_witness_vec_shape(&params.e_kem_0, nu_env)?;
            check_witness_vec_shape(std::slice::from_ref(&params.e_kem_1), 1)?;
            check_witness_vec_shape(&params.e_str, erest_len)?;

            match (params.witness_origin, &params.coset_perturbation_r) {
                (WitnessOrigin::MintIssuance, None) => {}
                (WitnessOrigin::MintIssuance, Some(_)) => {
                    return Err(Lnp22VeProverError::WitnessOriginMismatch {
                        expected_origin: WitnessOrigin::MintIssuance,
                        actual_origin: WitnessOrigin::TransferReissue,
                    });
                }
                (WitnessOrigin::TransferReissue, None) => {
                    return Err(Lnp22VeProverError::WitnessOriginMismatch {
                        expected_origin: WitnessOrigin::TransferReissue,
                        actual_origin: WitnessOrigin::MintIssuance,
                    });
                }
                (WitnessOrigin::TransferReissue, Some(r_poly)) => {
                    check_witness_vec_shape(std::slice::from_ref(r_poly), 1)?;
                    let r_zero =
                        bool::from(ct_is_all_zero_signed_polys(std::slice::from_ref(r_poly)));
                    let r_in_bounds = bool::from(ct_check_abs_bound(
                        std::slice::from_ref(r_poly),
                        bounds.max_coset_r_linf(),
                    ));
                    if r_zero || !r_in_bounds {
                        return Err(Lnp22VeProverError::CosetPerturbationOutOfBounds {
                            max_coset_r_linf: bounds.max_coset_r_linf(),
                        });
                    }
                }
            }

            if bool::from(ct_is_all_zero_signed_polys(&params.e_rest))
                || (bool::from(ct_is_all_zero_signed_polys(&params.s_eph))
                    && bool::from(ct_is_all_zero_signed_polys(&params.r_kem_0)))
            {
                return Err(Lnp22VeProverError::DegenerateZeroWitnessMaterial);
            }
            if !bool::from(ct_check_abs_bound(&params.a_head, bounds.max_a_head_linf())) {
                return Err(Lnp22VeProverError::AHeadInfinityBoundExceeded {
                    max_a_head_linf: bounds.max_a_head_linf(),
                });
            }
            if !bool::from(ct_check_abs_bound(
                &params.e_rest,
                bounds.max_credential_linf(),
            )) {
                return Err(Lnp22VeProverError::CredentialNormBoundExceeded {
                    max_linf: bounds.max_credential_linf(),
                    max_l2_squared: bounds.max_credential_l2_squared(),
                });
            }

            let bin_ok = ct_check_binary_polys(&params.b_eph_pos)
                & ct_check_binary_polys(&params.b_eph_neg)
                & ct_check_ternary_split(&params.b_eph_pos, &params.b_eph_neg, &params.s_eph);
            let cbd_ok = ct_check_abs_bound(&params.r_kem_0, CBD2_ABS_BOUND)
                & ct_check_abs_bound(&params.e_kem_0, CBD2_ABS_BOUND)
                & ct_check_abs_bound(std::slice::from_ref(&params.e_kem_1), CBD2_ABS_BOUND)
                & ct_check_abs_bound(&params.e_str, CBD2_ABS_BOUND);
            if !bool::from(bin_ok & cbd_ok) {
                return Err(Lnp22VeProverError::EnvelopeCiphertextWitnessMismatch);
            }
            Ok(())
        })();

        if let Err(err) = validation {
            scrub_witness_params(&mut params);
            return Err(err);
        }

        Ok(Self {
            parameter_set: params.parameter_set,
            witness_origin: params.witness_origin,
            a_head: params.a_head,
            e_rest: params.e_rest,
            coset_perturbation_r: params.coset_perturbation_r,
            b_eph_pos: params.b_eph_pos,
            b_eph_neg: params.b_eph_neg,
            s_eph: params.s_eph,
            r_kem_0: params.r_kem_0,
            e_kem_0: params.e_kem_0,
            e_kem_1: params.e_kem_1,
            e_str: params.e_str,
        })
    }

    /// Borrows the governing [`Lnp22VeParameterSet`].
    #[must_use]
    pub const fn parameter_set(&self) -> &Lnp22VeParameterSet {
        &self.parameter_set
    }
    /// Returns the closed [`WitnessOrigin`].
    #[must_use]
    pub const fn witness_origin(&self) -> WitnessOrigin {
        self.witness_origin
    }
    /// Borrows reconstructed `a_head ∈ R^ν`.
    #[must_use]
    pub fn a_head(&self) -> &[SignedPolynomial] {
        &self.a_head
    }
    /// Borrows credential tail `e_{rest} ∈ R^{e_rest_len}`.
    #[must_use]
    pub fn e_rest(&self) -> &[SignedPolynomial] {
        &self.e_rest
    }
    /// Borrows optional transfer coset perturbation `r ∈ R`.
    #[must_use]
    pub const fn coset_perturbation_r(&self) -> Option<&SignedPolynomial> {
        self.coset_perturbation_r.as_ref()
    }
    /// Borrows binary positive `s_{eph}` split `b^+_{eph} ∈ {0, 1}^{ν_{env} × 256}`.
    #[must_use]
    pub fn b_eph_pos(&self) -> &[SignedPolynomial] {
        &self.b_eph_pos
    }
    /// Borrows binary negative `s_{eph}` split `b^-_{eph} ∈ {0, 1}^{ν_{env} × 256}`.
    #[must_use]
    pub fn b_eph_neg(&self) -> &[SignedPolynomial] {
        &self.b_eph_neg
    }
    /// Borrows ternary ephemeral stream secret `s_{eph} ∈ {-1, 0, 1}^{ν_{env} × 256}`.
    #[must_use]
    pub fn s_eph(&self) -> &[SignedPolynomial] {
        &self.s_eph
    }
    /// Borrows `CBD_2` KEM randomness `r_{kem, 0} ∈ [-2, 2]^{ν_{env} × 256}`.
    #[must_use]
    pub fn r_kem_0(&self) -> &[SignedPolynomial] {
        &self.r_kem_0
    }
    /// Borrows `CBD_2` KEM vector noise `e_{kem, 0} ∈ [-2, 2]^{ν_{env} × 256}`.
    #[must_use]
    pub fn e_kem_0(&self) -> &[SignedPolynomial] {
        &self.e_kem_0
    }
    /// Borrows `CBD_2` KEM scalar noise `e_{kem, 1} ∈ [-2, 2]^{256}`.
    #[must_use]
    pub const fn e_kem_1(&self) -> &SignedPolynomial {
        &self.e_kem_1
    }
    /// Borrows `CBD_2` payload stream noise `e_{str} ∈ [-2, 2]^{e_rest_len × 256}`.
    #[must_use]
    pub fn e_str(&self) -> &[SignedPolynomial] {
        &self.e_str
    }
}

impl Debug for Lnp22VeDeliveryWitness {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Lnp22VeDeliveryWitness")
            .field("witness_origin", &self.witness_origin)
            .field("module_rank", &self.parameter_set.module_rank())
            .field("e_rest_len", &self.parameter_set.e_rest_len())
            .field("nu_env", &self.parameter_set.nu_env())
            .field(
                "has_coset_perturbation_r",
                &self.coset_perturbation_r.is_some(),
            )
            .field("secret_polynomials", &"[REDACTED]")
            .finish()
    }
}

impl Display for Lnp22VeDeliveryWitness {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Lnp22VeDeliveryWitness(origin={}, rank={}, e_rest_len={}, nu_env={}, [REDACTED])",
            self.witness_origin.name(),
            self.parameter_set.module_rank(),
            self.parameter_set.e_rest_len(),
            self.parameter_set.nu_env()
        )
    }
}

impl Drop for Lnp22VeDeliveryWitness {
    fn drop(&mut self) {
        scrub_signed_polynomial_vec(&mut self.a_head);
        scrub_signed_polynomial_vec(&mut self.e_rest);
        if let Some(mut r) = self.coset_perturbation_r.take() {
            scrub_signed_polynomial(&mut r);
        }
        scrub_signed_polynomial_vec(&mut self.b_eph_pos);
        scrub_signed_polynomial_vec(&mut self.b_eph_neg);
        scrub_signed_polynomial_vec(&mut self.s_eph);
        scrub_signed_polynomial_vec(&mut self.r_kem_0);
        scrub_signed_polynomial_vec(&mut self.e_kem_0);
        scrub_signed_polynomial(&mut self.e_kem_1);
        scrub_signed_polynomial_vec(&mut self.e_str);
        #[cfg(test)]
        if self.a_head.is_empty()
            && self.e_rest.is_empty()
            && self.coset_perturbation_r.is_none()
            && self.b_eph_pos.is_empty()
            && self.b_eph_neg.is_empty()
            && self.s_eph.is_empty()
            && self.r_kem_0.is_empty()
            && self.e_kem_0.is_empty()
            && self.e_kem_1.coefficients().iter().all(|&c| c == 0)
            && self.e_str.is_empty()
        {
            super::test::observe_scrubbed_container_cleared("Lnp22VeDeliveryWitness");
        }
    }
}

impl ZeroizeOnDrop for Lnp22VeDeliveryWitness {}

#[cfg(any(test, feature = "test-support"))]
fn ct_eq_signed_poly(lhs: &SignedPolynomial, rhs: &SignedPolynomial) -> Choice {
    if lhs.degree() != rhs.degree() || lhs.coefficients().len() != rhs.coefficients().len() {
        return Choice::from(0_u8);
    }
    let mut acc: u64 = 0;
    for (&a, &b) in lhs.coefficients().iter().zip(rhs.coefficients().iter()) {
        acc |= u64::from_ne_bytes((a ^ b).to_ne_bytes());
    }
    acc.ct_eq(&0_u64)
}

#[cfg(any(test, feature = "test-support"))]
fn ct_eq_signed_poly_slices(lhs: &[SignedPolynomial], rhs: &[SignedPolynomial]) -> Choice {
    if lhs.len() != rhs.len() {
        return Choice::from(0_u8);
    }
    let mut ok = Choice::from(1_u8);
    for (a, b) in lhs.iter().zip(rhs.iter()) {
        ok &= ct_eq_signed_poly(a, b);
    }
    ok
}

#[cfg(any(test, feature = "test-support"))]
impl ConstantTimeEq for Lnp22VeDeliveryWitness {
    fn ct_eq(&self, other: &Self) -> Choice {
        let meta_ok = Choice::from(u8::from(self.parameter_set == other.parameter_set))
            & Choice::from(u8::from(self.witness_origin == other.witness_origin));
        let coset_ok = match (&self.coset_perturbation_r, &other.coset_perturbation_r) {
            (Some(a), Some(b)) => ct_eq_signed_poly(a, b),
            (None, None) => Choice::from(1_u8),
            (Some(_), None) | (None, Some(_)) => Choice::from(0_u8),
        };
        meta_ok
            & coset_ok
            & ct_eq_signed_poly_slices(&self.a_head, &other.a_head)
            & ct_eq_signed_poly_slices(&self.e_rest, &other.e_rest)
            & ct_eq_signed_poly_slices(&self.b_eph_pos, &other.b_eph_pos)
            & ct_eq_signed_poly_slices(&self.b_eph_neg, &other.b_eph_neg)
            & ct_eq_signed_poly_slices(&self.s_eph, &other.s_eph)
            & ct_eq_signed_poly_slices(&self.r_kem_0, &other.r_kem_0)
            & ct_eq_signed_poly_slices(&self.e_kem_0, &other.e_kem_0)
            & ct_eq_signed_poly(&self.e_kem_1, &other.e_kem_1)
            & ct_eq_signed_poly_slices(&self.e_str, &other.e_str)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for Lnp22VeDeliveryWitness {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for Lnp22VeDeliveryWitness {}

impl Debug for RecoveredLnp22VeProvingInputs {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecoveredLnp22VeProvingInputs")
            .field("witness_form", &self.witness_product.form_descriptor())
            .field(
                "wrap_coins_form",
                &self.wrap_coins_product.form_descriptor(),
            )
            .field("proving_coin_form", &self.proving_coin.form_descriptor())
            .finish()
    }
}

impl Display for RecoveredLnp22VeProvingInputs {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "RecoveredLnp22VeProvingInputs(witness={}, wrap_coins={}, proving_coin={})",
            self.witness_product.form_descriptor().name(),
            self.wrap_coins_product.form_descriptor().name(),
            self.proving_coin.form_descriptor()
        )
    }
}

#[cfg(any(test, feature = "test-support"))]
impl ConstantTimeEq for RecoveredLnp22VeProvingInputs {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.witness_product.ct_eq(&other.witness_product)
            & self.wrap_coins_product.ct_eq(&other.wrap_coins_product)
            & self.proving_coin.ct_eq(&other.proving_coin)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for RecoveredLnp22VeProvingInputs {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for RecoveredLnp22VeProvingInputs {}

impl Lnp22VeSingleUseProvingError {
    /// Constructs a pre-effect recovery error preserving all three unconsumed single-use inputs by move.
    #[must_use]
    pub fn new(params: Lnp22VeSingleUseProvingErrorConstructorParams) -> Self {
        Self {
            inner: Box::new(Lnp22VeSingleUseProvingErrorData {
                reason: params.reason,
                unconsumed: params.unconsumed,
            }),
        }
    }

    /// Borrows the secret-free [`Lnp22VeProverError`] that refused single-use proving prior to wrapper consumption.
    #[must_use]
    pub fn reason(&self) -> &Lnp22VeProverError {
        &self.inner.reason
    }

    /// Consumes this error by value and returns the unconsumed [`RecoveredLnp22VeProvingInputs`] by move.
    #[must_use]
    pub fn into_unconsumed(self) -> RecoveredLnp22VeProvingInputs {
        self.inner.unconsumed
    }
}

impl Debug for Lnp22VeSingleUseProvingError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Lnp22VeSingleUseProvingError")
            .field("reason", &self.inner.reason)
            .field("unconsumed", &self.inner.unconsumed)
            .finish()
    }
}

impl Display for Lnp22VeSingleUseProvingError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "single-use LNP22 VE proving refused before commit ({}); inputs preserved ({})",
            self.inner.reason, self.inner.unconsumed
        )
    }
}

impl Error for Lnp22VeSingleUseProvingError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&self.inner.reason)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl ConstantTimeEq for Lnp22VeSingleUseProvingError {
    fn ct_eq(&self, other: &Self) -> Choice {
        Choice::from(u8::from(self.inner.reason == other.inner.reason))
            & self.inner.unconsumed.ct_eq(&other.inner.unconsumed)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for Lnp22VeSingleUseProvingError {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for Lnp22VeSingleUseProvingError {}
