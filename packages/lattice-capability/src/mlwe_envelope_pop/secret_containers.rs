//! Zeroize-on-drop secret containers (`MlweRecipientSecretKey`, `MlweSampledWrapCoins`, `MlweUnmaskedCredential`)
//! for [`super`].

use std::fmt::{Debug, Display, Formatter};

use boundary_wrappers::secret_wrapper::{SecretMaterialKind, SecretWrapper};
#[cfg(any(test, feature = "test-support"))]
use subtle::{Choice, ConstantTimeEq};
use zeroize::ZeroizeOnDrop;

use crate::discrete_gaussian::{CBD2_ABS_BOUND, TERNARY_ABS_BOUND};
use crate::ntt_ring::{CyclotomicDegree, SignedPolynomial};

#[cfg(any(test, feature = "test-support"))]
use super::descriptors::ct_eq_signed_poly_vecs;
use super::descriptors::{
    ct_check_signed_poly_bounds, ct_is_all_zero_signed_polys, scrub_signed_poly_vec,
};
use super::interface::{
    MlweEnvelopeParameterSet, MlweEnvelopePopError, MlwePackedComponent, MlweRecipientSecretKey,
    MlweRecipientSecretKeyConstructorParams, MlweRecipientSecretKeyTryNewReturn,
    MlweSampledWrapCoins, MlweSampledWrapCoinsConstructorParams, MlweSampledWrapCoinsTryNewReturn,
    MlweUnmaskedCredential, MlweUnmaskedCredentialConstructorParams,
    MlweUnmaskedCredentialTryNewReturn,
};

impl Debug for MlweRecipientSecretKeyConstructorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MlweRecipientSecretKeyConstructorParams")
            .field("security_category", &self.parameters.security_category())
            .field("s_b_len", &self.s_b_polynomials.len())
            .field(
                "short_secret_form",
                &self.short_secret_s_b.form_descriptor(),
            )
            .finish()
    }
}

impl MlweRecipientSecretKey {
    /// Validates `ν_{env}` `Primary256` polynomials, `RecipientEnvelopeSecret` classification, exact byte width,
    /// constant-time `|s_B| <= 2`, and non-zero secret hygiene, scrubbing rejected inputs on failure.
    pub fn try_new(
        mut params: MlweRecipientSecretKeyConstructorParams,
    ) -> MlweRecipientSecretKeyTryNewReturn {
        let nu_env = params.parameters.nu_env();
        if params.s_b_polynomials.len() != nu_env {
            scrub_signed_poly_vec(&mut params.s_b_polynomials);
            return Err(MlweEnvelopePopError::VectorLengthMismatch {
                expected_length: nu_env,
                actual_length: params.s_b_polynomials.len(),
            });
        }
        for poly in &params.s_b_polynomials {
            if poly.degree() != CyclotomicDegree::Primary256 {
                scrub_signed_poly_vec(&mut params.s_b_polynomials);
                return Err(MlweEnvelopePopError::ParameterSetMismatch);
            }
        }
        let form = params.short_secret_s_b.form_descriptor();
        if form.material_kind() != SecretMaterialKind::RecipientEnvelopeSecret {
            scrub_signed_poly_vec(&mut params.s_b_polynomials);
            return Err(MlweEnvelopePopError::SecretMaterialKindMismatch {
                expected_kind: SecretMaterialKind::RecipientEnvelopeSecret,
                actual_kind: form.material_kind(),
            });
        }
        let expected_bytes = params.parameters.secret_key_packed_bytes();
        if form.declared_byte_length() != expected_bytes {
            scrub_signed_poly_vec(&mut params.s_b_polynomials);
            return Err(MlweEnvelopePopError::PackedByteLengthMismatch {
                component: MlwePackedComponent::SecretKeySb,
                expected_bytes,
                actual_bytes: form.declared_byte_length(),
            });
        }
        if let Err(err) = ct_check_signed_poly_bounds(&params.s_b_polynomials, CBD2_ABS_BOUND, 0) {
            scrub_signed_poly_vec(&mut params.s_b_polynomials);
            return Err(err);
        }
        if bool::from(ct_is_all_zero_signed_polys(&params.s_b_polynomials)) {
            scrub_signed_poly_vec(&mut params.s_b_polynomials);
            return Err(MlweEnvelopePopError::DegenerateZeroSecretKey);
        }
        Ok(Self {
            parameters: params.parameters,
            s_b_polynomials: params.s_b_polynomials,
            short_secret_s_b: params.short_secret_s_b,
        })
    }

    /// Returns the governing validated [`MlweEnvelopeParameterSet`].
    #[must_use]
    pub const fn parameters(&self) -> &MlweEnvelopeParameterSet {
        &self.parameters
    }

    /// Borrows the short `CBD_2` secret key polynomials `s_B`.
    #[must_use]
    pub fn s_b_polynomials(&self) -> &[SignedPolynomial] {
        &self.s_b_polynomials
    }

    /// Borrows the packed [`SecretWrapper`] (`SecretMaterialKind::RecipientEnvelopeSecret`).
    #[must_use]
    pub const fn short_secret_s_b(&self) -> &SecretWrapper {
        &self.short_secret_s_b
    }
}

impl Debug for MlweRecipientSecretKey {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MlweRecipientSecretKey")
            .field("security_category", &self.parameters.security_category())
            .field("nu_env", &self.parameters.nu_env())
            .field(
                "short_secret_form",
                &self.short_secret_s_b.form_descriptor(),
            )
            .finish()
    }
}

impl Display for MlweRecipientSecretKey {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "MlweRecipientSecretKey({}, nu_env={}, {}, <redacted>)",
            self.parameters.security_category().name(),
            self.parameters.nu_env(),
            self.short_secret_s_b.form_descriptor()
        )
    }
}

impl Drop for MlweRecipientSecretKey {
    fn drop(&mut self) {
        scrub_signed_poly_vec(&mut self.s_b_polynomials);
        #[cfg(test)]
        super::test::observe_scrubbed_container_cleared("MlweRecipientSecretKey");
    }
}

impl ZeroizeOnDrop for MlweRecipientSecretKey {}

#[cfg(any(test, feature = "test-support"))]
impl ConstantTimeEq for MlweRecipientSecretKey {
    fn ct_eq(&self, other: &Self) -> Choice {
        Choice::from(u8::from(self.parameters == other.parameters))
            & ct_eq_signed_poly_vecs(&self.s_b_polynomials, &other.s_b_polynomials)
            & self.short_secret_s_b.ct_eq(&other.short_secret_s_b)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for MlweRecipientSecretKey {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for MlweRecipientSecretKey {}

impl Debug for MlweSampledWrapCoinsConstructorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MlweSampledWrapCoinsConstructorParams")
            .field("security_category", &self.parameters.security_category())
            .field("s_eph_len", &self.s_eph.len())
            .field("r_kem_0_len", &self.r_kem_0.len())
            .field("e_kem_0_len", &self.e_kem_0.len())
            .field("e_str_len", &self.e_str.len())
            .finish()
    }
}

fn scrub_coin_params(params: &mut MlweSampledWrapCoinsConstructorParams) {
    scrub_signed_poly_vec(&mut params.s_eph);
    scrub_signed_poly_vec(&mut params.r_kem_0);
    scrub_signed_poly_vec(&mut params.e_kem_0);
    scrub_signed_poly_vec(&mut params.e_str);
}

impl MlweSampledWrapCoins {
    /// Validates dimensions, `Primary256` degree, constant-time `|s_{eph}| <= 1` and `|CBD_2| <= 2`, and non-zero hygiene.
    pub fn try_new(
        mut params: MlweSampledWrapCoinsConstructorParams,
    ) -> MlweSampledWrapCoinsTryNewReturn {
        let nu_env = params.parameters.nu_env();
        let e_rest_len = params.parameters.e_rest_len();
        if params.s_eph.len() != nu_env {
            let actual = params.s_eph.len();
            scrub_coin_params(&mut params);
            return Err(MlweEnvelopePopError::VectorLengthMismatch {
                expected_length: nu_env,
                actual_length: actual,
            });
        }
        if params.r_kem_0.len() != nu_env {
            let actual = params.r_kem_0.len();
            scrub_coin_params(&mut params);
            return Err(MlweEnvelopePopError::VectorLengthMismatch {
                expected_length: nu_env,
                actual_length: actual,
            });
        }
        if params.e_kem_0.len() != nu_env {
            let actual = params.e_kem_0.len();
            scrub_coin_params(&mut params);
            return Err(MlweEnvelopePopError::VectorLengthMismatch {
                expected_length: nu_env,
                actual_length: actual,
            });
        }
        if params.e_str.len() != e_rest_len {
            let actual = params.e_str.len();
            scrub_coin_params(&mut params);
            return Err(MlweEnvelopePopError::VectorLengthMismatch {
                expected_length: e_rest_len,
                actual_length: actual,
            });
        }
        for poly in params
            .s_eph
            .iter()
            .chain(&params.r_kem_0)
            .chain(&params.e_kem_0)
            .chain(std::iter::once(&params.e_kem_1))
            .chain(&params.e_str)
        {
            if poly.degree() != CyclotomicDegree::Primary256 {
                scrub_coin_params(&mut params);
                return Err(MlweEnvelopePopError::ParameterSetMismatch);
            }
        }

        if let Err(err) = ct_check_signed_poly_bounds(&params.s_eph, TERNARY_ABS_BOUND, 0) {
            scrub_coin_params(&mut params);
            return Err(err);
        }
        if let Err(err) = ct_check_signed_poly_bounds(&params.r_kem_0, CBD2_ABS_BOUND, nu_env) {
            scrub_coin_params(&mut params);
            return Err(err);
        }
        let base_e0 = nu_env.saturating_mul(2);
        if let Err(err) = ct_check_signed_poly_bounds(&params.e_kem_0, CBD2_ABS_BOUND, base_e0) {
            scrub_coin_params(&mut params);
            return Err(err);
        }
        let base_e1 = nu_env.saturating_mul(3);
        if let Err(err) = ct_check_signed_poly_bounds(
            std::slice::from_ref(&params.e_kem_1),
            CBD2_ABS_BOUND,
            base_e1,
        ) {
            scrub_coin_params(&mut params);
            return Err(err);
        }
        let base_estr = base_e1.saturating_add(1);
        if let Err(err) = ct_check_signed_poly_bounds(&params.e_str, CBD2_ABS_BOUND, base_estr) {
            scrub_coin_params(&mut params);
            return Err(err);
        }

        let all_zero = ct_is_all_zero_signed_polys(&params.s_eph)
            & ct_is_all_zero_signed_polys(&params.r_kem_0)
            & ct_is_all_zero_signed_polys(&params.e_kem_0)
            & ct_is_all_zero_signed_polys(std::slice::from_ref(&params.e_kem_1))
            & ct_is_all_zero_signed_polys(&params.e_str);
        if bool::from(all_zero) {
            scrub_coin_params(&mut params);
            return Err(MlweEnvelopePopError::DegenerateZeroWrapCoins);
        }

        Ok(Self {
            parameters: params.parameters,
            s_eph: params.s_eph,
            r_kem_0: params.r_kem_0,
            e_kem_0: params.e_kem_0,
            e_kem_1: vec![params.e_kem_1],
            e_str: params.e_str,
        })
    }

    /// Returns the governing validated [`MlweEnvelopeParameterSet`].
    #[must_use]
    pub const fn parameters(&self) -> &MlweEnvelopeParameterSet {
        &self.parameters
    }

    /// Borrows ternary `s_{eph} ∈ {-1, 0, 1}^{ν_{env} × 256}`.
    #[must_use]
    pub fn s_eph(&self) -> &[SignedPolynomial] {
        &self.s_eph
    }

    /// Borrows `CBD_2` `r_{kem, 0} ∈ [-2, 2]^{ν_{env} × 256}`.
    #[must_use]
    pub fn r_kem_0(&self) -> &[SignedPolynomial] {
        &self.r_kem_0
    }

    /// Borrows `CBD_2` `e_{kem, 0} ∈ [-2, 2]^{ν_{env} × 256}`.
    #[must_use]
    pub fn e_kem_0(&self) -> &[SignedPolynomial] {
        &self.e_kem_0
    }

    /// Borrows `CBD_2` `e_{kem, 1} ∈ [-2, 2]^{256}`.
    ///
    /// Note: `e_kem_1` is populated with length `1` on construction and cleared only inside `Drop`.
    #[must_use]
    pub fn e_kem_1(&self) -> &SignedPolynomial {
        &self.e_kem_1[0]
    }

    /// Borrows `CBD_2` `e_{str} ∈ [-2, 2]^{e\_rest\_len × 256}`.
    #[must_use]
    pub fn e_str(&self) -> &[SignedPolynomial] {
        &self.e_str
    }
}

impl Debug for MlweSampledWrapCoins {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MlweSampledWrapCoins")
            .field("security_category", &self.parameters.security_category())
            .field("nu_env", &self.parameters.nu_env())
            .field("e_rest_len", &self.parameters.e_rest_len())
            .finish()
    }
}

impl Display for MlweSampledWrapCoins {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "MlweSampledWrapCoins({}, nu_env={}, e_rest_len={}, <redacted>)",
            self.parameters.security_category().name(),
            self.parameters.nu_env(),
            self.parameters.e_rest_len()
        )
    }
}

impl Drop for MlweSampledWrapCoins {
    fn drop(&mut self) {
        scrub_signed_poly_vec(&mut self.s_eph);
        scrub_signed_poly_vec(&mut self.r_kem_0);
        scrub_signed_poly_vec(&mut self.e_kem_0);
        scrub_signed_poly_vec(&mut self.e_kem_1);
        scrub_signed_poly_vec(&mut self.e_str);
        #[cfg(test)]
        super::test::observe_scrubbed_container_cleared("MlweSampledWrapCoins");
    }
}

impl ZeroizeOnDrop for MlweSampledWrapCoins {}

#[cfg(any(test, feature = "test-support"))]
impl ConstantTimeEq for MlweSampledWrapCoins {
    fn ct_eq(&self, other: &Self) -> Choice {
        Choice::from(u8::from(self.parameters == other.parameters))
            & ct_eq_signed_poly_vecs(&self.s_eph, &other.s_eph)
            & ct_eq_signed_poly_vecs(&self.r_kem_0, &other.r_kem_0)
            & ct_eq_signed_poly_vecs(&self.e_kem_0, &other.e_kem_0)
            & ct_eq_signed_poly_vecs(&self.e_kem_1, &other.e_kem_1)
            & ct_eq_signed_poly_vecs(&self.e_str, &other.e_str)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for MlweSampledWrapCoins {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for MlweSampledWrapCoins {}

impl Debug for MlweUnmaskedCredentialConstructorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MlweUnmaskedCredentialConstructorParams")
            .field("security_category", &self.parameters.security_category())
            .field("e_rest_len", &self.e_rest_polynomials.len())
            .field("credential_form", &self.credential_e_rest.form_descriptor())
            .finish()
    }
}

impl MlweUnmaskedCredential {
    /// Validates `e_rest_len` `Primary256` polynomials, `DecryptedCredential` classification, exact byte width,
    /// constant-time `|e_{rest}| <= payload_abs_bound`, and non-zero credential hygiene.
    pub fn try_new(
        mut params: MlweUnmaskedCredentialConstructorParams,
    ) -> MlweUnmaskedCredentialTryNewReturn {
        let e_rest_len = params.parameters.e_rest_len();
        if params.e_rest_polynomials.len() != e_rest_len {
            scrub_signed_poly_vec(&mut params.e_rest_polynomials);
            return Err(MlweEnvelopePopError::VectorLengthMismatch {
                expected_length: e_rest_len,
                actual_length: params.e_rest_polynomials.len(),
            });
        }
        for poly in &params.e_rest_polynomials {
            if poly.degree() != CyclotomicDegree::Primary256 {
                scrub_signed_poly_vec(&mut params.e_rest_polynomials);
                return Err(MlweEnvelopePopError::ParameterSetMismatch);
            }
        }
        let form = params.credential_e_rest.form_descriptor();
        if form.material_kind() != SecretMaterialKind::DecryptedCredential {
            scrub_signed_poly_vec(&mut params.e_rest_polynomials);
            return Err(MlweEnvelopePopError::SecretMaterialKindMismatch {
                expected_kind: SecretMaterialKind::DecryptedCredential,
                actual_kind: form.material_kind(),
            });
        }
        let expected_bytes = params.parameters.e_rest_packed_bytes();
        if form.declared_byte_length() != expected_bytes {
            scrub_signed_poly_vec(&mut params.e_rest_polynomials);
            return Err(MlweEnvelopePopError::PackedByteLengthMismatch {
                component: MlwePackedComponent::CredentialERest,
                expected_bytes,
                actual_bytes: form.declared_byte_length(),
            });
        }
        if let Err(err) = ct_check_signed_poly_bounds(
            &params.e_rest_polynomials,
            params.parameters.payload_abs_bound(),
            0,
        ) {
            scrub_signed_poly_vec(&mut params.e_rest_polynomials);
            return Err(err);
        }
        if bool::from(ct_is_all_zero_signed_polys(&params.e_rest_polynomials)) {
            scrub_signed_poly_vec(&mut params.e_rest_polynomials);
            return Err(MlweEnvelopePopError::DegenerateZeroCredentialPayload);
        }
        Ok(Self {
            parameters: params.parameters,
            e_rest_polynomials: params.e_rest_polynomials,
            credential_e_rest: params.credential_e_rest,
        })
    }

    /// Returns the governing validated [`MlweEnvelopeParameterSet`].
    #[must_use]
    pub const fn parameters(&self) -> &MlweEnvelopeParameterSet {
        &self.parameters
    }

    /// Borrows the unmasked `C12-MP` credential tail polynomials `e_{rest}`.
    #[must_use]
    pub fn e_rest_polynomials(&self) -> &[SignedPolynomial] {
        &self.e_rest_polynomials
    }

    /// Borrows the packed [`SecretWrapper`] (`SecretMaterialKind::DecryptedCredential`).
    #[must_use]
    pub const fn credential_e_rest(&self) -> &SecretWrapper {
        &self.credential_e_rest
    }
}

impl Debug for MlweUnmaskedCredential {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MlweUnmaskedCredential")
            .field("security_category", &self.parameters.security_category())
            .field("e_rest_len", &self.parameters.e_rest_len())
            .field("credential_form", &self.credential_e_rest.form_descriptor())
            .finish()
    }
}

impl Display for MlweUnmaskedCredential {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "MlweUnmaskedCredential({}, e_rest_len={}, {}, <redacted>)",
            self.parameters.security_category().name(),
            self.parameters.e_rest_len(),
            self.credential_e_rest.form_descriptor()
        )
    }
}

impl Drop for MlweUnmaskedCredential {
    fn drop(&mut self) {
        scrub_signed_poly_vec(&mut self.e_rest_polynomials);
        #[cfg(test)]
        super::test::observe_scrubbed_container_cleared("MlweUnmaskedCredential");
    }
}

impl ZeroizeOnDrop for MlweUnmaskedCredential {}

#[cfg(any(test, feature = "test-support"))]
impl ConstantTimeEq for MlweUnmaskedCredential {
    fn ct_eq(&self, other: &Self) -> Choice {
        Choice::from(u8::from(self.parameters == other.parameters))
            & ct_eq_signed_poly_vecs(&self.e_rest_polynomials, &other.e_rest_polynomials)
            & self.credential_e_rest.ct_eq(&other.credential_e_rest)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for MlweUnmaskedCredential {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for MlweUnmaskedCredential {}
