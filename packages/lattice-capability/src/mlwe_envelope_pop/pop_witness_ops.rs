//! `0x09` `ctMlwePopVerify` `T1` short-key witness reconstruction (`e_B = center_lift(t_B - B_0^T · s_B mod p)`),
//! `R_p`-linear `B_0^T · s + e mod p` evaluation, `B_1` BDLOP inner-product projection, and trial auxiliary sampling.

use tiny_keccak::{Hasher, Shake, Xof};
use zeroize::Zeroize;

use crate::abdlop_commitment::{
    AbdlopModulusRing, AbdlopPublicMatrix, AbdlopRingElement, IAbdlopCommitmentCapability,
};
use crate::discrete_gaussian::{CBD2_ABS_BOUND, IDiscreteGaussianCapability};
use crate::ntt_ring::{
    CenterLiftParams, CenterLiftPayload, CyclotomicDegree, EmbedSignedParams, EmbedSignedPayload,
    ILatticeRingCapability, NttForwardParams, NttForwardPayload, NttInnerProductParams,
    NttInnerProductPayload, NttInverseParams, NttInversePayload, PrimeRingDescriptor,
    RING_DEGREE_PRIMARY, RingAddModParams, RingAddModPayload, RingPolynomial, RingSubModParams,
    RingSubModPayload, SignedPolynomial, VectorNormsParams, VectorNormsPayload,
};

use super::descriptors::scrub_signed_poly_vec;
use super::interface::{
    MLWE_T1_POP_CONTEXT_TAG, MlweEnvelopeParameterSet, MlweEnvelopePopEngine, MlweEnvelopePopError,
    MlweRecipientPublicKey, MlweRecipientPublicMatrix,
};
use super::interface_containers::{Stage4QuadAndKeyMask, TrialBdlopAuxiliaries};
use super::pop_algebra::{
    crt_from_u64_slices, crt_ntt_slice_inner_product, crt_slice_to_ntt_vec, extract_pop_crt_ring,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) enum PopTestCorruptionMode {
    None,
    #[cfg(test)]
    CorruptVQuad,
    #[cfg(test)]
    CorruptUMask,
}

/// Samples one trial's bimodal sign `b_sign ∈ {-1, 1}`, `λ / 2` zero-anchored trace-garbage masks `g_j`, and `q_1_mask`.
pub(super) fn sample_trial_bdlop_auxiliaries(
    parameters: &MlweEnvelopeParameterSet,
    proving_seed_bytes: &[u8],
    transcript_context: &[u8],
    statement_bytes: &[u8],
    trial_index: u64,
) -> Result<TrialBdlopAuxiliaries, MlweEnvelopePopError> {
    let pop_abdlop = parameters.pop_abdlop();
    let modulus_ring = pop_abdlop.modulus_ring();
    let crt = extract_pop_crt_ring(modulus_ring)?;
    let p_ring = crt.primary_ring();
    let q2_ring = crt.auxiliary_ring();
    let half_lambda = pop_abdlop
        .garbage_boost_lambda()
        .checked_div(2)
        .unwrap_or(1);

    let mut shake = Shake::v256();
    shake.update(MLWE_T1_POP_CONTEXT_TAG);
    shake.update(b"bdlop-aux-v1");
    shake.update(&trial_index.to_le_bytes());
    shake.update(
        &u32::try_from(transcript_context.len())
            .unwrap_or(0)
            .to_le_bytes(),
    );
    shake.update(transcript_context);
    shake.update(
        &u32::try_from(statement_bytes.len())
            .unwrap_or(0)
            .to_le_bytes(),
    );
    shake.update(statement_bytes);
    shake.update(
        &u32::try_from(proving_seed_bytes.len())
            .unwrap_or(0)
            .to_le_bytes(),
    );
    shake.update(proving_seed_bytes);

    let mut sign_byte = [0_u8; 1];
    shake.squeeze(&mut sign_byte);
    let b_sign = if (sign_byte[0] & 1) == 0 { 1_i8 } else { -1_i8 };
    sign_byte.zeroize();

    let mut garbage_masks = Vec::with_capacity(half_lambda);
    for _ in 0..half_lambda {
        let mut p_coeffs = squeeze_mod_vec(&mut shake, p_ring);
        let mut q2_coeffs = squeeze_mod_vec(&mut shake, q2_ring);
        p_coeffs[0] = 0;
        p_coeffs[128] = 0;
        q2_coeffs[0] = 0;
        q2_coeffs[128] = 0;
        garbage_masks.push(crt_from_u64_slices(modulus_ring, p_coeffs, q2_coeffs)?);
    }

    let q1_p = squeeze_mod_vec(&mut shake, p_ring);
    let q1_q2 = squeeze_mod_vec(&mut shake, q2_ring);
    let q1_mask = crt_from_u64_slices(modulus_ring, q1_p, q1_q2)?;

    Ok(TrialBdlopAuxiliaries {
        bimodal_sign: b_sign,
        garbage_masks,
        q1_mask,
    })
}

fn squeeze_mod_vec(shake: &mut Shake, ring: &PrimeRingDescriptor) -> Vec<u64> {
    let modulus = ring.modulus();
    let bits = ring.modulus_bits();
    let mask = if bits >= u64::BITS {
        u64::MAX
    } else {
        1_u64.wrapping_shl(bits).saturating_sub(1)
    };
    let mut out = Vec::with_capacity(RING_DEGREE_PRIMARY);
    let mut word = [0_u8; 8];
    while out.len() < RING_DEGREE_PRIMARY {
        shake.squeeze(&mut word);
        let cand = u64::from_le_bytes(word) & mask;
        if cand < modulus {
            out.push(cand);
        }
    }
    word.zeroize();
    out
}

impl<R, G, A> MlweEnvelopePopEngine<R, G, A>
where
    R: ILatticeRingCapability,
    G: IDiscreteGaussianCapability,
    A: IAbdlopCommitmentCapability,
{
    /// Evaluates `B_0^T · vec_s + vec_e mod p` over `R_p^{ν_{env}}`.
    pub(super) fn compute_bt_s_plus_e_mod_p(
        &self,
        public_matrix: &MlweRecipientPublicMatrix,
        vec_s: &[SignedPolynomial],
        vec_e: &[SignedPolynomial],
    ) -> Result<Vec<RingPolynomial>, MlweEnvelopePopError> {
        let ring = public_matrix.parameters().payload_ring().clone();
        let nu_env = public_matrix.parameters().nu_env();
        let mut s_ntt = Vec::with_capacity(nu_env);
        for s_poly in vec_s {
            let s_mod = self
                .lattice_ring
                .embed_signed(
                    EmbedSignedParams { ring: ring.clone() },
                    EmbedSignedPayload { polynomial: s_poly },
                )
                .map_err(MlweEnvelopePopError::LatticeRing)?
                .polynomial;
            s_ntt.push(
                self.lattice_ring
                    .ntt_forward(
                        NttForwardParams { ring: ring.clone() },
                        NttForwardPayload { polynomial: &s_mod },
                    )
                    .map_err(MlweEnvelopePopError::LatticeRing)?
                    .ntt_polynomial,
            );
        }

        let mut out = Vec::with_capacity(nu_env);
        for (col_idx, e_poly) in vec_e.iter().enumerate() {
            let bt_row = public_matrix
                .transpose_ntt_rows
                .get(col_idx)
                .map_or(&[][..], Vec::as_slice);
            let prod_ntt = self
                .lattice_ring
                .ntt_inner_product(
                    NttInnerProductParams { ring: ring.clone() },
                    NttInnerProductPayload {
                        lhs: bt_row,
                        rhs: &s_ntt,
                    },
                )
                .map_err(MlweEnvelopePopError::LatticeRing)?
                .inner_product;
            let bt_s = self
                .lattice_ring
                .ntt_inverse(
                    NttInverseParams { ring: ring.clone() },
                    NttInversePayload {
                        ntt_polynomial: &prod_ntt,
                    },
                )
                .map_err(MlweEnvelopePopError::LatticeRing)?
                .polynomial;
            let e_mod = self
                .lattice_ring
                .embed_signed(
                    EmbedSignedParams { ring: ring.clone() },
                    EmbedSignedPayload { polynomial: e_poly },
                )
                .map_err(MlweEnvelopePopError::LatticeRing)?
                .polynomial;
            let sum = self
                .lattice_ring
                .add_mod(
                    RingAddModParams { ring: ring.clone() },
                    RingAddModPayload {
                        lhs: &bt_s,
                        rhs: &e_mod,
                    },
                )
                .map_err(MlweEnvelopePopError::LatticeRing)?
                .sum;
            out.push(sum);
        }
        s_ntt.clear();
        Ok(out)
    }

    /// Reconstructs `e_B = center_lift(t_B - B_0^T · s_B mod p)` and checks `‖e_B‖_∞ <= 2` and `‖(s_B, e_B)‖_2^2 <= pop_bound_squared`.
    pub(super) fn reconstruct_short_witness_w_pop(
        &self,
        parameters: &MlweEnvelopeParameterSet,
        public_matrix: &MlweRecipientPublicMatrix,
        public_key: &MlweRecipientPublicKey,
        s_b: &[SignedPolynomial],
    ) -> Result<Vec<SignedPolynomial>, MlweEnvelopePopError> {
        let ring = parameters.payload_ring().clone();
        let nu_env = parameters.nu_env();
        let mut sb_ntt = Vec::with_capacity(nu_env);
        for s_poly in s_b {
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
        }

        let mut e_b = Vec::with_capacity(nu_env);
        for (col_idx, tb_poly) in public_key.t_b_polynomials().iter().enumerate() {
            let bt_row = public_matrix
                .transpose_ntt_rows
                .get(col_idx)
                .map_or(&[][..], Vec::as_slice);
            let prod_ntt = self
                .lattice_ring
                .ntt_inner_product(
                    NttInnerProductParams { ring: ring.clone() },
                    NttInnerProductPayload {
                        lhs: bt_row,
                        rhs: &sb_ntt,
                    },
                )
                .map_err(MlweEnvelopePopError::LatticeRing)?
                .inner_product;
            let bt_s = self
                .lattice_ring
                .ntt_inverse(
                    NttInverseParams { ring: ring.clone() },
                    NttInversePayload {
                        ntt_polynomial: &prod_ntt,
                    },
                )
                .map_err(MlweEnvelopePopError::LatticeRing)?
                .polynomial;
            let diff = self
                .lattice_ring
                .sub_mod(
                    RingSubModParams { ring: ring.clone() },
                    RingSubModPayload {
                        lhs: tb_poly,
                        rhs: &bt_s,
                    },
                )
                .map_err(MlweEnvelopePopError::LatticeRing)?
                .difference;
            let lifted = self
                .lattice_ring
                .center_lift(
                    CenterLiftParams { ring: ring.clone() },
                    CenterLiftPayload { polynomial: &diff },
                )
                .map_err(MlweEnvelopePopError::LatticeRing)?
                .centered;
            e_b.push(lifted);
        }
        sb_ntt.clear();

        let eb_norms = match self.lattice_ring.vector_norms(
            VectorNormsParams {
                degree: CyclotomicDegree::Primary256,
            },
            VectorNormsPayload { polynomials: &e_b },
        ) {
            Ok(ok) => ok,
            Err(err) => {
                scrub_signed_poly_vec(&mut e_b);
                return Err(MlweEnvelopePopError::LatticeRing(err));
            }
        };
        if eb_norms.linf_norm > CBD2_ABS_BOUND {
            scrub_signed_poly_vec(&mut e_b);
            return Err(MlweEnvelopePopError::SecretKeyPublicKeyMismatch);
        }

        let mut w_pop = Vec::with_capacity(nu_env.saturating_mul(2));
        w_pop.extend_from_slice(s_b);
        w_pop.append(&mut e_b);

        let w_norms = match self.lattice_ring.vector_norms(
            VectorNormsParams {
                degree: CyclotomicDegree::Primary256,
            },
            VectorNormsPayload {
                polynomials: &w_pop,
            },
        ) {
            Ok(ok) => ok,
            Err(err) => {
                scrub_signed_poly_vec(&mut w_pop);
                return Err(MlweEnvelopePopError::LatticeRing(err));
            }
        };
        if w_norms.l2_norm_squared > parameters.pop_bound_squared() {
            scrub_signed_poly_vec(&mut w_pop);
            return Err(MlweEnvelopePopError::SecretKeyPublicKeyMismatch);
        }
        Ok(w_pop)
    }

    pub(super) fn compute_b1_times_vec(
        &self,
        abdlop_matrix: &AbdlopPublicMatrix,
        modulus_ring: &AbdlopModulusRing,
        head_vec: &[AbdlopRingElement],
    ) -> Result<Vec<AbdlopRingElement>, MlweEnvelopePopError> {
        let rows = abdlop_matrix.b1_rows();
        let head_ntt = crt_slice_to_ntt_vec(&self.lattice_ring, modulus_ring, head_vec)?;
        let mut out = Vec::with_capacity(rows.len());
        for b1_row in rows {
            let row_ntt = crt_slice_to_ntt_vec(&self.lattice_ring, modulus_ring, b1_row)?;
            let prod = crt_ntt_slice_inner_product(
                &self.lattice_ring,
                modulus_ring,
                &row_ntt.primary,
                &row_ntt.auxiliary,
                &head_ntt.primary,
                &head_ntt.auxiliary,
            )?;
            out.push(prod);
        }
        Ok(out)
    }

    pub(super) fn apply_test_corruption(
        &self,
        parameters: &MlweEnvelopeParameterSet,
        modulus_ring: &AbdlopModulusRing,
        v_quad: AbdlopRingElement,
        u_mask: Vec<RingPolynomial>,
        corruption: PopTestCorruptionMode,
    ) -> Result<Stage4QuadAndKeyMask, MlweEnvelopePopError> {
        let _ = (parameters, modulus_ring);
        match corruption {
            PopTestCorruptionMode::None => Ok(Stage4QuadAndKeyMask {
                v_quad_element: v_quad,
                u_mask_polynomials: u_mask,
            }),
            #[cfg(test)]
            PopTestCorruptionMode::CorruptVQuad => {
                let one = super::pop_algebra::crt_constant_u128(modulus_ring, 1)?;
                let bad_vq =
                    super::pop_algebra::crt_add(&self.lattice_ring, modulus_ring, &v_quad, &one)?;
                Ok(Stage4QuadAndKeyMask {
                    v_quad_element: bad_vq,
                    u_mask_polynomials: u_mask,
                })
            }
            #[cfg(test)]
            PopTestCorruptionMode::CorruptUMask => {
                let mut bad_u = u_mask;
                if let Some(first) = bad_u.first_mut() {
                    let mut c0 = first.coefficients().to_vec();
                    let p = parameters.payload_ring().modulus();
                    c0[0] = c0[0].saturating_add(1).checked_rem(p).unwrap_or(0);
                    *first =
                        RingPolynomial::try_new(crate::ntt_ring::RingPolynomialConstructorParams {
                            ring: parameters.payload_ring().clone(),
                            coefficients: c0,
                        })
                        .map_err(MlweEnvelopePopError::LatticeRing)?;
                }
                Ok(Stage4QuadAndKeyMask {
                    v_quad_element: v_quad,
                    u_mask_polynomials: bad_u,
                })
            }
        }
    }
}
