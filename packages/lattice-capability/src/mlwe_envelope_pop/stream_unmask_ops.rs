//! Bit-packed envelope ciphertext decoding (`decode_envelope_ciphertext`) and constant-time KEM + `E81` `1`-step
//! stream unmasking (`unmask_credential_stream`) on [`super::MlweEnvelopePopEngine`].

use boundary_wrappers::secret_wrapper::SecretMaterialKind;
use subtle::{Choice, ConditionallySelectable};
use zeroize::Zeroize;

use crate::abdlop_commitment::IAbdlopCommitmentCapability;
use crate::discrete_gaussian::{CBD2_ABS_BOUND, IDiscreteGaussianCapability};
use crate::ntt_ring::{
    CenterLiftParams, CenterLiftPayload, CyclotomicDegree, EmbedSignedParams, EmbedSignedPayload,
    ILatticeRingCapability, NttForwardParams, NttForwardPayload, NttInnerProductParams,
    NttInnerProductPayload, NttInverseParams, NttInversePayload, PackSecretPolynomialsParams,
    PackSecretPolynomialsPayload, RING_DEGREE_PRIMARY, RingSubModParams, RingSubModPayload,
    SignedPolynomial, SignedPolynomialConstructorParams, UnpackBitPackedPolynomialParams,
    UnpackBitPackedPolynomialPayload,
};

use super::descriptors::{
    ct_is_all_zero_signed_polys, is_all_zero_ring_polys, scrub_signed_poly_vec,
};
use super::interface::{
    MlweEnvelopeCiphertext, MlweEnvelopeCiphertextConstructorParams, MlweEnvelopePopEngine,
    MlweEnvelopePopError, MlwePackedComponent, MlweUnmaskedCredential,
    MlweUnmaskedCredentialConstructorParams, STREAM_PAYLOAD_SCALE, STREAM_ROUNDING_OFFSET,
    TERNARY_RADIX_BASE,
};
use super::interface_envelope_ops::{
    DecodeEnvelopeCiphertextParams, DecodeEnvelopeCiphertextPayload,
    DecodeEnvelopeCiphertextReturn, DecodeEnvelopeCiphertextSuccessReturn,
    UnmaskCredentialStreamParams, UnmaskCredentialStreamPayload, UnmaskCredentialStreamReturn,
    UnmaskCredentialStreamSuccessReturn,
};
use super::parameter_set::poly_packed_bytes_d256;

impl<R, G, A> MlweEnvelopePopEngine<R, G, A>
where
    R: ILatticeRingCapability,
    G: IDiscreteGaussianCapability,
    A: IAbdlopCommitmentCapability,
{
    /// Validates and unpacks bit-packed `(kem_ciphertext_ct_kem, payload_stream_ct_pay)` into `MlweEnvelopeCiphertext`.
    pub(super) fn decode_envelope_ciphertext_impl(
        &self,
        params: DecodeEnvelopeCiphertextParams,
        payload: DecodeEnvelopeCiphertextPayload<'_>,
    ) -> DecodeEnvelopeCiphertextReturn {
        let expected_kem_bytes = params.parameters.ct_kem_packed_bytes();
        if payload.kem_ciphertext_ct_kem.len() != expected_kem_bytes {
            return Err(MlweEnvelopePopError::PackedByteLengthMismatch {
                component: MlwePackedComponent::KemCiphertextCtKem,
                expected_bytes: expected_kem_bytes,
                actual_bytes: payload.kem_ciphertext_ct_kem.len(),
            });
        }
        let expected_pay_bytes = params.parameters.ct_pay_packed_bytes();
        if payload.payload_stream_ct_pay.len() != expected_pay_bytes {
            return Err(MlweEnvelopePopError::PackedByteLengthMismatch {
                component: MlwePackedComponent::PayloadStreamCtPay,
                expected_bytes: expected_pay_bytes,
                actual_bytes: payload.payload_stream_ct_pay.len(),
            });
        }
        let ring = params.parameters.payload_ring();
        let bit_width = ring.modulus_bits();
        let per_poly_bytes = poly_packed_bytes_d256(bit_width)
            .ok_or(MlweEnvelopePopError::PopAbdlopConfigurationInvalid)?;

        let mut kem_polys = Vec::with_capacity(params.parameters.nu_env().saturating_add(1));
        for chunk in payload.kem_ciphertext_ct_kem.chunks_exact(per_poly_bytes) {
            kem_polys.push(
                self.lattice_ring
                    .unpack_bit_packed_polynomial(
                        UnpackBitPackedPolynomialParams {
                            ring: ring.clone(),
                            bit_width,
                        },
                        UnpackBitPackedPolynomialPayload { bytes: chunk },
                    )
                    .map_err(MlweEnvelopePopError::LatticeRing)?
                    .polynomial,
            );
        }
        let Some(v_kem) = kem_polys.pop() else {
            return Err(MlweEnvelopePopError::DegenerateZeroCiphertext);
        };
        let u_kem = kem_polys;

        let mut ct_pay_polynomials = Vec::with_capacity(params.parameters.e_rest_len());
        for chunk in payload.payload_stream_ct_pay.chunks_exact(per_poly_bytes) {
            ct_pay_polynomials.push(
                self.lattice_ring
                    .unpack_bit_packed_polynomial(
                        UnpackBitPackedPolynomialParams {
                            ring: ring.clone(),
                            bit_width,
                        },
                        UnpackBitPackedPolynomialPayload { bytes: chunk },
                    )
                    .map_err(MlweEnvelopePopError::LatticeRing)?
                    .polynomial,
            );
        }

        if (is_all_zero_ring_polys(&u_kem) && is_all_zero_ring_polys(std::slice::from_ref(&v_kem)))
            || is_all_zero_ring_polys(&ct_pay_polynomials)
        {
            return Err(MlweEnvelopePopError::DegenerateZeroCiphertext);
        }

        let ciphertext =
            MlweEnvelopeCiphertext::try_new(MlweEnvelopeCiphertextConstructorParams {
                parameters: params.parameters,
                u_kem,
                v_kem,
                ct_pay_polynomials,
                kem_ciphertext_ct_kem: payload.kem_ciphertext_ct_kem.to_vec(),
                payload_stream_ct_pay: payload.payload_stream_ct_pay.to_vec(),
            })?;
        Ok(DecodeEnvelopeCiphertextSuccessReturn { ciphertext })
    }

    /// Constant-time KEM + `E81` `1`-step stream unmasking with noise-box and payload amplitude verification.
    pub(super) fn unmask_credential_stream_impl(
        &self,
        params: UnmaskCredentialStreamParams,
        payload: UnmaskCredentialStreamPayload<'_>,
    ) -> UnmaskCredentialStreamReturn {
        if payload.secret_key.parameters() != &params.parameters
            || payload.stream_matrix.parameters() != &params.parameters
            || payload.ciphertext.parameters() != &params.parameters
        {
            return Err(MlweEnvelopePopError::ParameterSetMismatch);
        }

        let ring = params.parameters.payload_ring().clone();
        let nu_env = params.parameters.nu_env();
        let e_rest_len = params.parameters.e_rest_len();

        let mut sb_ntt = Vec::with_capacity(nu_env);
        let mut ukem_ntt = Vec::with_capacity(nu_env);
        for (s_poly, u_poly) in payload
            .secret_key
            .s_b_polynomials()
            .iter()
            .zip(payload.ciphertext.u_kem())
        {
            let s_mod = self
                .lattice_ring
                .embed_signed(
                    EmbedSignedParams { ring: ring.clone() },
                    EmbedSignedPayload { polynomial: s_poly },
                )
                .map_err(MlweEnvelopePopError::LatticeRing)?
                .polynomial;
            sb_ntt.push(
                self.lattice_ring
                    .ntt_forward(
                        NttForwardParams { ring: ring.clone() },
                        NttForwardPayload { polynomial: &s_mod },
                    )
                    .map_err(MlweEnvelopePopError::LatticeRing)?
                    .ntt_polynomial,
            );
            ukem_ntt.push(
                self.lattice_ring
                    .ntt_forward(
                        NttForwardParams { ring: ring.clone() },
                        NttForwardPayload { polynomial: u_poly },
                    )
                    .map_err(MlweEnvelopePopError::LatticeRing)?
                    .ntt_polynomial,
            );
        }

        let sb_u_ntt = self
            .lattice_ring
            .ntt_inner_product(
                NttInnerProductParams { ring: ring.clone() },
                NttInnerProductPayload {
                    lhs: &sb_ntt,
                    rhs: &ukem_ntt,
                },
            )
            .map_err(MlweEnvelopePopError::LatticeRing)?
            .inner_product;
        sb_ntt.clear();
        ukem_ntt.clear();

        let sb_u = self
            .lattice_ring
            .ntt_inverse(
                NttInverseParams { ring: ring.clone() },
                NttInversePayload {
                    ntt_polynomial: &sb_u_ntt,
                },
            )
            .map_err(MlweEnvelopePopError::LatticeRing)?
            .polynomial;
        let v_minus_sb_u = self
            .lattice_ring
            .sub_mod(
                RingSubModParams { ring: ring.clone() },
                RingSubModPayload {
                    lhs: payload.ciphertext.v_kem(),
                    rhs: &sb_u,
                },
            )
            .map_err(MlweEnvelopePopError::LatticeRing)?
            .difference;
        let w_kem = self
            .lattice_ring
            .center_lift(
                CenterLiftParams { ring: ring.clone() },
                CenterLiftPayload {
                    polynomial: &v_minus_sb_u,
                },
            )
            .map_err(MlweEnvelopePopError::LatticeRing)?
            .centered;

        let delta_i128 = i128::from(params.parameters.kem_message_scale());
        let half_delta_i128 = delta_i128.checked_div(2).unwrap_or(0);
        let nu_u32 = u32::try_from(nu_env).unwrap_or(0);
        let max_m_abs_u64 = TERNARY_RADIX_BASE
            .checked_pow(nu_u32)
            .unwrap_or(1)
            .saturating_sub(1)
            .checked_div(2)
            .unwrap_or(0);
        let max_kem_noise = params.parameters.max_kem_noise();

        let mut kem_violation = Choice::from(0_u8);
        let mut bad_kem_idx: u64 = 0;
        let mut s_eph_matrix = vec![vec![0_i64; RING_DEGREE_PRIMARY]; nu_env];

        for (coeff_idx, &w_val) in w_kem.coefficients().iter().enumerate() {
            let coeff_idx_u64 = u64::try_from(coeff_idx).unwrap_or(0);
            let w_i128 = i128::from(w_val);
            let m_hat = w_i128
                .saturating_add(half_delta_i128)
                .div_euclid(delta_i128);
            let residual = w_i128.saturating_sub(delta_i128.saturating_mul(m_hat));
            let res_abs = u64::try_from(residual.unsigned_abs()).unwrap_or(u64::MAX);
            let m_abs = u64::try_from(m_hat.unsigned_abs()).unwrap_or(u64::MAX);

            let (_, borrow_noise) = max_kem_noise.overflowing_sub(res_abs);
            let (_, borrow_m) = max_m_abs_u64.overflowing_sub(m_abs);
            let exceeds = Choice::from(u8::from(borrow_noise | borrow_m));
            let take_first = exceeds & (!kem_violation);
            bad_kem_idx = u64::conditional_select(&bad_kem_idx, &coeff_idx_u64, take_first);
            kem_violation |= exceeds;

            let m_i64_candidate = i64::try_from(m_hat).unwrap_or(0);
            let mut rem = i64::conditional_select(&m_i64_candidate, &0_i64, exceeds);
            for row in &mut s_eph_matrix {
                let shifted = rem.saturating_add(1);
                let digit = shifted.rem_euclid(3).saturating_sub(1);
                if let Some(slot) = row.get_mut(coeff_idx) {
                    *slot = digit;
                }
                rem = shifted.div_euclid(3);
            }
            rem.zeroize();
        }
        drop(w_kem);

        if bool::from(kem_violation) {
            for row in &mut s_eph_matrix {
                row.as_mut_slice().zeroize();
            }
            return Err(MlweEnvelopePopError::KemDecryptionNoiseOutOfBounds {
                coefficient_index: usize::try_from(bad_kem_idx).unwrap_or(0),
                max_kem_noise,
            });
        }

        let mut s_eph_ntt = Vec::with_capacity(nu_env);
        for mut row_coeffs in s_eph_matrix {
            let s_poly = match SignedPolynomial::try_new(SignedPolynomialConstructorParams {
                degree: CyclotomicDegree::Primary256,
                coefficients: row_coeffs.clone(),
            }) {
                Ok(p) => {
                    row_coeffs.as_mut_slice().zeroize();
                    p
                }
                Err(err) => {
                    row_coeffs.as_mut_slice().zeroize();
                    s_eph_ntt.clear();
                    return Err(MlweEnvelopePopError::LatticeRing(err));
                }
            };
            let s_mod = self
                .lattice_ring
                .embed_signed(
                    EmbedSignedParams { ring: ring.clone() },
                    EmbedSignedPayload {
                        polynomial: &s_poly,
                    },
                )
                .map_err(MlweEnvelopePopError::LatticeRing)?
                .polynomial;
            s_eph_ntt.push(
                self.lattice_ring
                    .ntt_forward(
                        NttForwardParams { ring: ring.clone() },
                        NttForwardPayload { polynomial: &s_mod },
                    )
                    .map_err(MlweEnvelopePopError::LatticeRing)?
                    .ntt_polynomial,
            );
        }

        let scale_i64 = i64::try_from(STREAM_PAYLOAD_SCALE).unwrap_or(8);
        let round_i64 = i64::try_from(STREAM_ROUNDING_OFFSET).unwrap_or(4);
        let payload_abs_bound = params.parameters.payload_abs_bound();

        let mut stream_violation = Choice::from(0_u8);
        let mut bad_stream_poly: u64 = 0;
        let mut bad_stream_coeff: u64 = 0;

        let mut payload_violation = Choice::from(0_u8);
        let mut bad_payload_poly: u64 = 0;
        let mut bad_payload_coeff: u64 = 0;

        let mut e_hat_polys = Vec::with_capacity(e_rest_len);
        for (poly_idx, ct_pay_row) in payload.ciphertext.ct_pay_polynomials().iter().enumerate() {
            let poly_idx_u64 = u64::try_from(poly_idx).unwrap_or(0);
            let astr_row = payload
                .stream_matrix
                .ntt_rows
                .get(poly_idx)
                .map_or(&[][..], Vec::as_slice);
            let prod_ntt = match self.lattice_ring.ntt_inner_product(
                NttInnerProductParams { ring: ring.clone() },
                NttInnerProductPayload {
                    lhs: astr_row,
                    rhs: &s_eph_ntt,
                },
            ) {
                Ok(ok) => ok.inner_product,
                Err(err) => {
                    s_eph_ntt.clear();
                    scrub_signed_poly_vec(&mut e_hat_polys);
                    return Err(MlweEnvelopePopError::LatticeRing(err));
                }
            };
            let astr_s = match self.lattice_ring.ntt_inverse(
                NttInverseParams { ring: ring.clone() },
                NttInversePayload {
                    ntt_polynomial: &prod_ntt,
                },
            ) {
                Ok(ok) => ok.polynomial,
                Err(err) => {
                    s_eph_ntt.clear();
                    scrub_signed_poly_vec(&mut e_hat_polys);
                    return Err(MlweEnvelopePopError::LatticeRing(err));
                }
            };
            let diff_mod = match self.lattice_ring.sub_mod(
                RingSubModParams { ring: ring.clone() },
                RingSubModPayload {
                    lhs: ct_pay_row,
                    rhs: &astr_s,
                },
            ) {
                Ok(ok) => ok.difference,
                Err(err) => {
                    s_eph_ntt.clear();
                    scrub_signed_poly_vec(&mut e_hat_polys);
                    return Err(MlweEnvelopePopError::LatticeRing(err));
                }
            };
            let w_pay = match self.lattice_ring.center_lift(
                CenterLiftParams { ring: ring.clone() },
                CenterLiftPayload {
                    polynomial: &diff_mod,
                },
            ) {
                Ok(ok) => ok.centered,
                Err(err) => {
                    s_eph_ntt.clear();
                    scrub_signed_poly_vec(&mut e_hat_polys);
                    return Err(MlweEnvelopePopError::LatticeRing(err));
                }
            };

            let mut e_coeffs = Vec::with_capacity(RING_DEGREE_PRIMARY);
            for (coeff_idx, &w_val) in w_pay.coefficients().iter().enumerate() {
                let coeff_idx_u64 = u64::try_from(coeff_idx).unwrap_or(0);
                let e_val = w_val.saturating_add(round_i64).div_euclid(scale_i64);
                let noise_res = w_val.saturating_sub(e_val.saturating_mul(scale_i64));
                let noise_abs = noise_res.unsigned_abs();
                let e_abs = e_val.unsigned_abs();

                let (_, borrow_stream) = CBD2_ABS_BOUND.overflowing_sub(noise_abs);
                let ex_stream = Choice::from(u8::from(borrow_stream));
                let take_stream = ex_stream & (!stream_violation);
                bad_stream_poly =
                    u64::conditional_select(&bad_stream_poly, &poly_idx_u64, take_stream);
                bad_stream_coeff =
                    u64::conditional_select(&bad_stream_coeff, &coeff_idx_u64, take_stream);
                stream_violation |= ex_stream;

                let (_, borrow_pay) = payload_abs_bound.overflowing_sub(e_abs);
                let ex_pay = Choice::from(u8::from(borrow_pay));
                let take_pay = ex_pay & (!payload_violation);
                bad_payload_poly =
                    u64::conditional_select(&bad_payload_poly, &poly_idx_u64, take_pay);
                bad_payload_coeff =
                    u64::conditional_select(&bad_payload_coeff, &coeff_idx_u64, take_pay);
                payload_violation |= ex_pay;

                let safe_e = i64::conditional_select(&e_val, &0_i64, ex_stream | ex_pay);
                e_coeffs.push(safe_e);
            }
            drop(w_pay);

            match SignedPolynomial::try_new(SignedPolynomialConstructorParams {
                degree: CyclotomicDegree::Primary256,
                coefficients: e_coeffs,
            }) {
                Ok(poly) => e_hat_polys.push(poly),
                Err(err) => {
                    s_eph_ntt.clear();
                    scrub_signed_poly_vec(&mut e_hat_polys);
                    return Err(MlweEnvelopePopError::LatticeRing(err));
                }
            }
        }
        s_eph_ntt.clear();

        if bool::from(stream_violation) {
            scrub_signed_poly_vec(&mut e_hat_polys);
            return Err(MlweEnvelopePopError::StreamNoiseOutOfBounds {
                polynomial_index: usize::try_from(bad_stream_poly).unwrap_or(0),
                coefficient_index: usize::try_from(bad_stream_coeff).unwrap_or(0),
                max_stream_noise: CBD2_ABS_BOUND,
            });
        }
        if bool::from(payload_violation) {
            scrub_signed_poly_vec(&mut e_hat_polys);
            return Err(MlweEnvelopePopError::PayloadCoefficientOutOfBounds {
                polynomial_index: usize::try_from(bad_payload_poly).unwrap_or(0),
                coefficient_index: usize::try_from(bad_payload_coeff).unwrap_or(0),
                max_payload_abs_bound: payload_abs_bound,
            });
        }
        if bool::from(ct_is_all_zero_signed_polys(&e_hat_polys)) {
            scrub_signed_poly_vec(&mut e_hat_polys);
            return Err(MlweEnvelopePopError::DegenerateZeroCredentialPayload);
        }

        let credential_e_rest = match self.lattice_ring.pack_secret_polynomials(
            PackSecretPolynomialsParams {
                degree: CyclotomicDegree::Primary256,
                coefficient_bound: payload_abs_bound,
                material_kind: SecretMaterialKind::DecryptedCredential,
            },
            PackSecretPolynomialsPayload {
                polynomials: &e_hat_polys,
            },
        ) {
            Ok(ok) => ok.secret_wrapper,
            Err(err) => {
                scrub_signed_poly_vec(&mut e_hat_polys);
                return Err(MlweEnvelopePopError::LatticeRing(err));
            }
        };

        let credential =
            MlweUnmaskedCredential::try_new(MlweUnmaskedCredentialConstructorParams {
                parameters: params.parameters,
                e_rest_polynomials: e_hat_polys,
                credential_e_rest,
            })?;
        Ok(UnmaskCredentialStreamSuccessReturn { credential })
    }
}
