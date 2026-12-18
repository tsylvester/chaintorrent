//! Zero-error balanced base-`3` KEM + `E81` `I_ν`-omitted `8 * e_{rest}` stream masking (`mask_credential_stream`)
//! on [`super::MlweEnvelopePopEngine`].

use zeroize::Zeroize;

use crate::abdlop_commitment::IAbdlopCommitmentCapability;
use crate::discrete_gaussian::IDiscreteGaussianCapability;
use crate::ntt_ring::{
    CyclotomicDegree, EmbedSignedParams, EmbedSignedPayload, ILatticeRingCapability,
    NttForwardParams, NttForwardPayload, NttInnerProductParams, NttInnerProductPayload,
    NttInverseParams, NttInversePayload, PackBitPackedPolynomialParams,
    PackBitPackedPolynomialPayload, RING_DEGREE_PRIMARY, RingAddModParams, RingAddModPayload,
    RingScaleModParams, RingScaleModPayload, SignedPolynomial, SignedPolynomialConstructorParams,
};

use super::descriptors::{ct_check_payload_poly_bounds, ct_is_all_zero_signed_polys};
use super::interface::{
    MlweEnvelopeCiphertext, MlweEnvelopeCiphertextConstructorParams, MlweEnvelopePopEngine,
    MlweEnvelopePopError, STREAM_PAYLOAD_SCALE, TERNARY_RADIX_BASE,
};
use super::interface_envelope_ops::{
    MaskCredentialStreamParams, MaskCredentialStreamPayload, MaskCredentialStreamReturn,
    MaskCredentialStreamSuccessReturn,
};

/// Encodes `m_{eph} = ∑_{j=0}^{ν_{env} - 1} 3^j · s_{eph, j}` as an exact `SignedPolynomial`.
fn compose_ternary_kem_message(
    s_eph: &[SignedPolynomial],
) -> Result<SignedPolynomial, MlweEnvelopePopError> {
    let mut coeffs = vec![0_i64; RING_DEGREE_PRIMARY];
    let mut power_3: i64 = 1;
    let base_i64 = i64::try_from(TERNARY_RADIX_BASE).unwrap_or(3);
    for poly in s_eph {
        for (slot, &digit) in coeffs.iter_mut().zip(poly.coefficients()) {
            let term = digit.saturating_mul(power_3);
            *slot = slot.saturating_add(term);
        }
        power_3 = power_3.saturating_mul(base_i64);
    }
    let result = SignedPolynomial::try_new(SignedPolynomialConstructorParams {
        degree: CyclotomicDegree::Primary256,
        coefficients: coeffs.clone(),
    })
    .map_err(MlweEnvelopePopError::LatticeRing);
    coeffs.as_mut_slice().zeroize();
    result
}

impl<R, G, A> MlweEnvelopePopEngine<R, G, A>
where
    R: ILatticeRingCapability,
    G: IDiscreteGaussianCapability,
    A: IAbdlopCommitmentCapability,
{
    /// Masks `e_{rest}` under `(B_0, t_B, A_{str})` and `wrap_coins` into `MlweEnvelopeCiphertext`.
    pub(super) fn mask_credential_stream_impl(
        &self,
        params: MaskCredentialStreamParams,
        payload: MaskCredentialStreamPayload<'_>,
    ) -> MaskCredentialStreamReturn {
        if payload.public_key.parameters() != &params.parameters
            || payload.public_matrix.parameters() != &params.parameters
            || payload.stream_matrix.parameters() != &params.parameters
            || payload.wrap_coins.parameters() != &params.parameters
            || payload.public_matrix.matrix_seed_b() != payload.public_key.matrix_seed_b()
            || payload.stream_matrix.matrix_seed_b() != payload.public_key.matrix_seed_b()
        {
            return Err(MlweEnvelopePopError::ParameterSetMismatch);
        }

        let e_rest_len = params.parameters.e_rest_len();
        if payload.e_rest_polynomials.len() != e_rest_len {
            return Err(MlweEnvelopePopError::VectorLengthMismatch {
                expected_length: e_rest_len,
                actual_length: payload.e_rest_polynomials.len(),
            });
        }
        for poly in payload.e_rest_polynomials {
            if poly.degree() != CyclotomicDegree::Primary256 {
                return Err(MlweEnvelopePopError::ParameterSetMismatch);
            }
        }
        ct_check_payload_poly_bounds(
            payload.e_rest_polynomials,
            params.parameters.payload_abs_bound(),
        )?;
        if bool::from(ct_is_all_zero_signed_polys(payload.e_rest_polynomials)) {
            return Err(MlweEnvelopePopError::DegenerateZeroCredentialPayload);
        }

        let ring = params.parameters.payload_ring().clone();
        let nu_env = params.parameters.nu_env();
        let bit_width = ring.modulus_bits();

        let mut r_kem_ntt = Vec::with_capacity(nu_env);
        for r_poly in payload.wrap_coins.r_kem_0() {
            let embedded = self
                .lattice_ring
                .embed_signed(
                    EmbedSignedParams { ring: ring.clone() },
                    EmbedSignedPayload { polynomial: r_poly },
                )
                .map_err(MlweEnvelopePopError::LatticeRing)?
                .polynomial;
            let ntt = self
                .lattice_ring
                .ntt_forward(
                    NttForwardParams { ring: ring.clone() },
                    NttForwardPayload {
                        polynomial: &embedded,
                    },
                )
                .map_err(MlweEnvelopePopError::LatticeRing)?
                .ntt_polynomial;
            r_kem_ntt.push(ntt);
        }

        let mut s_eph_ntt = Vec::with_capacity(nu_env);
        for s_poly in payload.wrap_coins.s_eph() {
            let embedded = self
                .lattice_ring
                .embed_signed(
                    EmbedSignedParams { ring: ring.clone() },
                    EmbedSignedPayload { polynomial: s_poly },
                )
                .map_err(MlweEnvelopePopError::LatticeRing)?
                .polynomial;
            let ntt = self
                .lattice_ring
                .ntt_forward(
                    NttForwardParams { ring: ring.clone() },
                    NttForwardPayload {
                        polynomial: &embedded,
                    },
                )
                .map_err(MlweEnvelopePopError::LatticeRing)?
                .ntt_polynomial;
            s_eph_ntt.push(ntt);
        }

        let mut u_kem = Vec::with_capacity(nu_env);
        let mut kem_ciphertext_ct_kem = Vec::with_capacity(params.parameters.ct_kem_packed_bytes());
        for (row_idx, e0_poly) in payload.wrap_coins.e_kem_0().iter().enumerate() {
            let b0_row = payload
                .public_matrix
                .ntt_rows
                .get(row_idx)
                .map_or(&[][..], Vec::as_slice);
            let prod_ntt = self
                .lattice_ring
                .ntt_inner_product(
                    NttInnerProductParams { ring: ring.clone() },
                    NttInnerProductPayload {
                        lhs: b0_row,
                        rhs: &r_kem_ntt,
                    },
                )
                .map_err(MlweEnvelopePopError::LatticeRing)?
                .inner_product;
            let b0_r = self
                .lattice_ring
                .ntt_inverse(
                    NttInverseParams { ring: ring.clone() },
                    NttInversePayload {
                        ntt_polynomial: &prod_ntt,
                    },
                )
                .map_err(MlweEnvelopePopError::LatticeRing)?
                .polynomial;
            let e0_mod = self
                .lattice_ring
                .embed_signed(
                    EmbedSignedParams { ring: ring.clone() },
                    EmbedSignedPayload {
                        polynomial: e0_poly,
                    },
                )
                .map_err(MlweEnvelopePopError::LatticeRing)?
                .polynomial;
            let u_row = self
                .lattice_ring
                .add_mod(
                    RingAddModParams { ring: ring.clone() },
                    RingAddModPayload {
                        lhs: &b0_r,
                        rhs: &e0_mod,
                    },
                )
                .map_err(MlweEnvelopePopError::LatticeRing)?
                .sum;
            let packed_u = self
                .lattice_ring
                .pack_bit_packed_polynomial(
                    PackBitPackedPolynomialParams {
                        ring: ring.clone(),
                        bit_width,
                    },
                    PackBitPackedPolynomialPayload { polynomial: &u_row },
                )
                .map_err(MlweEnvelopePopError::LatticeRing)?
                .bytes;
            kem_ciphertext_ct_kem.extend_from_slice(&packed_u);
            u_kem.push(u_row);
        }

        let mut tb_ntt = Vec::with_capacity(nu_env);
        for tb_poly in payload.public_key.t_b_polynomials() {
            tb_ntt.push(
                self.lattice_ring
                    .ntt_forward(
                        NttForwardParams { ring: ring.clone() },
                        NttForwardPayload {
                            polynomial: tb_poly,
                        },
                    )
                    .map_err(MlweEnvelopePopError::LatticeRing)?
                    .ntt_polynomial,
            );
        }
        let tb_r_ntt = self
            .lattice_ring
            .ntt_inner_product(
                NttInnerProductParams { ring: ring.clone() },
                NttInnerProductPayload {
                    lhs: &tb_ntt,
                    rhs: &r_kem_ntt,
                },
            )
            .map_err(MlweEnvelopePopError::LatticeRing)?
            .inner_product;
        r_kem_ntt.clear();
        let tb_r = self
            .lattice_ring
            .ntt_inverse(
                NttInverseParams { ring: ring.clone() },
                NttInversePayload {
                    ntt_polynomial: &tb_r_ntt,
                },
            )
            .map_err(MlweEnvelopePopError::LatticeRing)?
            .polynomial;
        let e1_mod = self
            .lattice_ring
            .embed_signed(
                EmbedSignedParams { ring: ring.clone() },
                EmbedSignedPayload {
                    polynomial: payload.wrap_coins.e_kem_1(),
                },
            )
            .map_err(MlweEnvelopePopError::LatticeRing)?
            .polynomial;
        let tb_r_plus_e1 = self
            .lattice_ring
            .add_mod(
                RingAddModParams { ring: ring.clone() },
                RingAddModPayload {
                    lhs: &tb_r,
                    rhs: &e1_mod,
                },
            )
            .map_err(MlweEnvelopePopError::LatticeRing)?
            .sum;

        let m_eph_signed = compose_ternary_kem_message(payload.wrap_coins.s_eph())?;
        let m_eph_mod = self
            .lattice_ring
            .embed_signed(
                EmbedSignedParams { ring: ring.clone() },
                EmbedSignedPayload {
                    polynomial: &m_eph_signed,
                },
            )
            .map_err(MlweEnvelopePopError::LatticeRing)?
            .polynomial;
        drop(m_eph_signed);
        let scaled_m_eph = self
            .lattice_ring
            .scale_mod(
                RingScaleModParams {
                    ring: ring.clone(),
                    scalar: params.parameters.kem_message_scale(),
                },
                RingScaleModPayload {
                    polynomial: &m_eph_mod,
                },
            )
            .map_err(MlweEnvelopePopError::LatticeRing)?
            .scaled;
        let v_kem = self
            .lattice_ring
            .add_mod(
                RingAddModParams { ring: ring.clone() },
                RingAddModPayload {
                    lhs: &tb_r_plus_e1,
                    rhs: &scaled_m_eph,
                },
            )
            .map_err(MlweEnvelopePopError::LatticeRing)?
            .sum;
        let packed_v = self
            .lattice_ring
            .pack_bit_packed_polynomial(
                PackBitPackedPolynomialParams {
                    ring: ring.clone(),
                    bit_width,
                },
                PackBitPackedPolynomialPayload { polynomial: &v_kem },
            )
            .map_err(MlweEnvelopePopError::LatticeRing)?
            .bytes;
        kem_ciphertext_ct_kem.extend_from_slice(&packed_v);

        let mut ct_pay_polynomials = Vec::with_capacity(e_rest_len);
        let mut payload_stream_ct_pay = Vec::with_capacity(params.parameters.ct_pay_packed_bytes());
        for (row_idx, (estr_poly, erest_poly)) in payload
            .wrap_coins
            .e_str()
            .iter()
            .zip(payload.e_rest_polynomials)
            .enumerate()
        {
            let astr_row = payload
                .stream_matrix
                .ntt_rows
                .get(row_idx)
                .map_or(&[][..], Vec::as_slice);
            let prod_ntt = self
                .lattice_ring
                .ntt_inner_product(
                    NttInnerProductParams { ring: ring.clone() },
                    NttInnerProductPayload {
                        lhs: astr_row,
                        rhs: &s_eph_ntt,
                    },
                )
                .map_err(MlweEnvelopePopError::LatticeRing)?
                .inner_product;
            let astr_s = self
                .lattice_ring
                .ntt_inverse(
                    NttInverseParams { ring: ring.clone() },
                    NttInversePayload {
                        ntt_polynomial: &prod_ntt,
                    },
                )
                .map_err(MlweEnvelopePopError::LatticeRing)?
                .polynomial;
            let estr_mod = self
                .lattice_ring
                .embed_signed(
                    EmbedSignedParams { ring: ring.clone() },
                    EmbedSignedPayload {
                        polynomial: estr_poly,
                    },
                )
                .map_err(MlweEnvelopePopError::LatticeRing)?
                .polynomial;
            let erest_mod = self
                .lattice_ring
                .embed_signed(
                    EmbedSignedParams { ring: ring.clone() },
                    EmbedSignedPayload {
                        polynomial: erest_poly,
                    },
                )
                .map_err(MlweEnvelopePopError::LatticeRing)?
                .polynomial;
            let scaled_erest = self
                .lattice_ring
                .scale_mod(
                    RingScaleModParams {
                        ring: ring.clone(),
                        scalar: STREAM_PAYLOAD_SCALE,
                    },
                    RingScaleModPayload {
                        polynomial: &erest_mod,
                    },
                )
                .map_err(MlweEnvelopePopError::LatticeRing)?
                .scaled;
            let masked_noise = self
                .lattice_ring
                .add_mod(
                    RingAddModParams { ring: ring.clone() },
                    RingAddModPayload {
                        lhs: &astr_s,
                        rhs: &estr_mod,
                    },
                )
                .map_err(MlweEnvelopePopError::LatticeRing)?
                .sum;
            let ct_pay_row = self
                .lattice_ring
                .add_mod(
                    RingAddModParams { ring: ring.clone() },
                    RingAddModPayload {
                        lhs: &masked_noise,
                        rhs: &scaled_erest,
                    },
                )
                .map_err(MlweEnvelopePopError::LatticeRing)?
                .sum;
            let packed_row = self
                .lattice_ring
                .pack_bit_packed_polynomial(
                    PackBitPackedPolynomialParams {
                        ring: ring.clone(),
                        bit_width,
                    },
                    PackBitPackedPolynomialPayload {
                        polynomial: &ct_pay_row,
                    },
                )
                .map_err(MlweEnvelopePopError::LatticeRing)?
                .bytes;
            payload_stream_ct_pay.extend_from_slice(&packed_row);
            ct_pay_polynomials.push(ct_pay_row);
        }
        s_eph_ntt.clear();

        let ciphertext =
            MlweEnvelopeCiphertext::try_new(MlweEnvelopeCiphertextConstructorParams {
                parameters: params.parameters,
                u_kem,
                v_kem,
                ct_pay_polynomials,
                kem_ciphertext_ct_kem,
                payload_stream_ct_pay,
            })?;
        Ok(MaskCredentialStreamSuccessReturn { ciphertext })
    }
}
