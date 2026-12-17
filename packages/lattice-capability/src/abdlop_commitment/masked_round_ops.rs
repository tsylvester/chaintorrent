//! `ABDLOP` commitment (`Power2Round_q`), first-round masked commitment (`Decompose_q`), and pure-integer
//! constant-time rejection-sampling (`StandardRej1`, `OneTimeSignRej2`, `BimodalRej0`) implementations on
//! [`super::AbdlopCommitmentEngine`].

use subtle::{Choice, ConditionallySelectable};
use tiny_keccak::{Hasher, Shake, Xof};
use zeroize::Zeroize;

use crate::discrete_gaussian::{
    IDiscreteGaussianCapability, MAX_DOMAIN_TAG_BYTE_LENGTH, MAX_SAMPLER_SEED_BYTE_LENGTH,
    MIN_SAMPLER_SEED_BYTE_LENGTH,
};
use crate::ntt_ring::{
    ILatticeRingCapability, MAX_MODULE_DIMENSION, SignedPolynomial,
    SignedPolynomialConstructorParams,
};

use super::interface::{
    AbdlopCommitment, AbdlopCommitmentEngine, AbdlopCommitmentError, AbdlopCommitmentOpening,
    AbdlopMaskedRound,
};
use super::interface_ops::{
    CommitMessagesParams, CommitMessagesPayload, CommitMessagesReturn, CommitMessagesSuccessReturn,
    ComputeMaskedRoundParams, ComputeMaskedRoundPayload, ComputeMaskedRoundReturn,
    ComputeMaskedRoundSuccessReturn, EvaluateRejectionSampleParams, EvaluateRejectionSamplePayload,
    EvaluateRejectionSampleReturn, EvaluateRejectionSampleSuccessReturn,
};
use super::rejection_ct::ct_evaluate_rejection_decision;
use super::residue_decompose_ct::{decompose_q, power2_round_q};
use super::ring_helpers::{
    add_ring_elements, element_canonical_residues_u128, element_from_residues_u128,
    embed_signed_element, ntt_forward_element, ntt_inner_product_to_element,
};

impl<R: ILatticeRingCapability, G: IDiscreteGaussianCapability> AbdlopCommitmentEngine<R, G> {
    /// Evaluates `ABDLOP` commitments `(t_{A,1}, t_B)` and zeroize-on-drop `AbdlopCommitmentOpening`.
    pub(super) fn commit_messages_impl(
        &self,
        params: CommitMessagesParams,
        payload: CommitMessagesPayload<'_>,
    ) -> CommitMessagesReturn {
        let abdlop = &params.abdlop;
        Self::check_matrix_matches_abdlop(payload.matrix, abdlop)?;

        let ring = abdlop.modulus_ring();
        let degree = ring.degree();
        let n = abdlop.ajtai_rows_n();
        let m1 = abdlop.ajtai_cols_m1();
        let ell = abdlop.bdlop_rows_ell();
        let m2 = abdlop.randomness_cols_m2();

        if payload.ajtai_witness_s1.len() != m1 {
            return Err(AbdlopCommitmentError::VectorLengthMismatch {
                expected_length: m1,
                actual_length: payload.ajtai_witness_s1.len(),
            });
        }
        if payload.bdlop_message_m.len() != ell {
            return Err(AbdlopCommitmentError::VectorLengthMismatch {
                expected_length: ell,
                actual_length: payload.bdlop_message_m.len(),
            });
        }
        if payload.randomness_s2.len() != m2 {
            return Err(AbdlopCommitmentError::VectorLengthMismatch {
                expected_length: m2,
                actual_length: payload.randomness_s2.len(),
            });
        }
        for poly in payload.ajtai_witness_s1.iter().chain(payload.randomness_s2) {
            if poly.degree() != degree {
                return Err(AbdlopCommitmentError::DegreeMismatch {
                    expected_degree: degree,
                    actual_degree: poly.degree(),
                });
            }
        }
        for msg in payload.bdlop_message_m {
            if msg.modulus_ring() != ring {
                return Err(AbdlopCommitmentError::ModulusRingMismatch {
                    expected_degree: degree,
                    expected_modulus: ring.modulus(),
                    actual_degree: msg.degree(),
                    actual_modulus: msg.modulus_ring().modulus(),
                });
            }
        }

        // Constant-time full-vector scan for |s_{2,j,i}| <= randomness_bound_nu.
        let nu = abdlop.randomness_bound_nu();
        let mut found_violation = Choice::from(0);
        let mut bad_poly: u64 = 0;
        let mut bad_coeff: u64 = 0;
        for (p_idx, poly) in payload.randomness_s2.iter().enumerate() {
            let p_u64 = u64::try_from(p_idx).unwrap_or(0);
            for (c_idx, &coeff) in poly.coefficients().iter().enumerate() {
                let c_u64 = u64::try_from(c_idx).unwrap_or(0);
                let abs_c = coeff.unsigned_abs();
                let diff = u128::from(nu).wrapping_sub(u128::from(abs_c));
                let exceeds = Choice::from(u8::try_from(diff.wrapping_shr(127) & 1).unwrap_or(0));
                let take_first = (!found_violation) & exceeds;
                bad_poly = u64::conditional_select(&bad_poly, &p_u64, take_first);
                bad_coeff = u64::conditional_select(&bad_coeff, &c_u64, take_first);
                found_violation |= exceeds;
            }
        }
        if bool::from(found_violation) {
            return Err(AbdlopCommitmentError::SecretRandomnessBoundExceeded {
                polynomial_index: usize::try_from(bad_poly).unwrap_or(0),
                coefficient_index: usize::try_from(bad_coeff).unwrap_or(0),
                max_abs_bound: nu,
            });
        }

        let t_a_full = self.compute_ajtai_linear_combination(
            payload.matrix,
            payload.ajtai_witness_s1,
            payload.randomness_s2,
        )?;

        let head_len = m2.saturating_sub(n);
        let mut s21_ntt = Vec::with_capacity(head_len);
        for poly in payload.randomness_s2.iter().take(head_len) {
            let el = embed_signed_element(&self.ring_capability, ring, poly)?;
            s21_ntt.push(ntt_forward_element(&self.ring_capability, &el)?);
        }
        let mut t_b = Vec::with_capacity(ell);
        for (row_idx, msg_k) in payload.bdlop_message_m.iter().enumerate() {
            let b1_ntt = payload
                .matrix
                .b1_ntt_rows
                .get(row_idx)
                .map_or(&[][..], Vec::as_slice);
            let b1_s21 =
                ntt_inner_product_to_element(&self.ring_capability, ring, b1_ntt, &s21_ntt)?;
            t_b.push(add_ring_elements(
                &self.ring_capability,
                ring,
                &b1_s21,
                msg_k,
            )?);
        }

        let d = degree.degree();
        let d_cut = abdlop.d_cut_bits();
        let (t_a_high, t_a_low) = if d_cut == 0 {
            let mut zeros = Vec::with_capacity(n);
            for _ in 0..n {
                zeros.push(
                    SignedPolynomial::try_new(SignedPolynomialConstructorParams {
                        degree,
                        coefficients: vec![0_i64; d],
                    })
                    .map_err(AbdlopCommitmentError::LatticeRing)?,
                );
            }
            (t_a_full, zeros)
        } else {
            let mut highs = Vec::with_capacity(n);
            let mut lows = Vec::with_capacity(n);
            for row_el in &t_a_full {
                let mut residues =
                    element_canonical_residues_u128(&self.ring_capability, ring, row_el)?;
                let mut r1_vec = Vec::with_capacity(d);
                let mut r0_vec = Vec::with_capacity(d);
                for &r in &residues {
                    let mut split = power2_round_q(r, d_cut);
                    r1_vec.push(split.high_r1);
                    r0_vec.push(split.low_r0);
                    split.zeroize();
                }
                residues.zeroize();
                highs.push(element_from_residues_u128(ring, &r1_vec)?);
                lows.push(
                    SignedPolynomial::try_new(SignedPolynomialConstructorParams {
                        degree,
                        coefficients: r0_vec,
                    })
                    .map_err(AbdlopCommitmentError::LatticeRing)?,
                );
            }
            (highs, lows)
        };

        Ok(CommitMessagesSuccessReturn {
            commitment: AbdlopCommitment { t_a_high, t_b },
            opening: AbdlopCommitmentOpening {
                modulus_ring: ring.clone(),
                ajtai_witness_s1: payload.ajtai_witness_s1.to_vec(),
                bdlop_message_m: payload.bdlop_message_m.to_vec(),
                randomness_s2: payload.randomness_s2.to_vec(),
                t_a_low,
            },
        })
    }

    /// Evaluates `compute_masked_commitment_round` (`w` or `Decompose_q(w, gamma_cut)`).
    pub(super) fn compute_masked_commitment_round_impl(
        &self,
        params: ComputeMaskedRoundParams,
        payload: ComputeMaskedRoundPayload<'_>,
    ) -> ComputeMaskedRoundReturn {
        let abdlop = &params.abdlop;
        Self::check_matrix_matches_abdlop(payload.matrix, abdlop)?;

        let ring = abdlop.modulus_ring();
        let degree = ring.degree();
        let n = abdlop.ajtai_rows_n();
        let m1 = abdlop.ajtai_cols_m1();
        let m2 = abdlop.randomness_cols_m2();

        if payload.mask_y1.len() != m1 {
            return Err(AbdlopCommitmentError::VectorLengthMismatch {
                expected_length: m1,
                actual_length: payload.mask_y1.len(),
            });
        }
        if payload.mask_y2.len() != m2 {
            return Err(AbdlopCommitmentError::VectorLengthMismatch {
                expected_length: m2,
                actual_length: payload.mask_y2.len(),
            });
        }
        for poly in payload.mask_y1.iter().chain(payload.mask_y2) {
            if poly.degree() != degree {
                return Err(AbdlopCommitmentError::DegreeMismatch {
                    expected_degree: degree,
                    actual_degree: poly.degree(),
                });
            }
        }

        let w_full = self.compute_ajtai_linear_combination(
            payload.matrix,
            payload.mask_y1,
            payload.mask_y2,
        )?;
        let d = degree.degree();
        let gamma = abdlop.gamma_cut();

        let (w_high_or_full, w_low) = if gamma == 0 {
            let mut zeros = Vec::with_capacity(n);
            for _ in 0..n {
                zeros.push(
                    SignedPolynomial::try_new(SignedPolynomialConstructorParams {
                        degree,
                        coefficients: vec![0_i64; d],
                    })
                    .map_err(AbdlopCommitmentError::LatticeRing)?,
                );
            }
            (w_full, zeros)
        } else {
            let q = ring.modulus();
            let mut highs = Vec::with_capacity(n);
            let mut lows = Vec::with_capacity(n);
            for row_el in &w_full {
                let mut residues =
                    element_canonical_residues_u128(&self.ring_capability, ring, row_el)?;
                let mut w1_vec = Vec::with_capacity(d);
                let mut w0_vec = Vec::with_capacity(d);
                for &r in &residues {
                    let mut split = decompose_q(r, gamma, q);
                    w1_vec.push(split.high_r1);
                    w0_vec.push(split.low_r0);
                    split.zeroize();
                }
                residues.zeroize();
                highs.push(element_from_residues_u128(ring, &w1_vec)?);
                lows.push(
                    SignedPolynomial::try_new(SignedPolynomialConstructorParams {
                        degree,
                        coefficients: w0_vec,
                    })
                    .map_err(AbdlopCommitmentError::LatticeRing)?,
                );
            }
            (highs, lows)
        };

        Ok(ComputeMaskedRoundSuccessReturn {
            masked_round: AbdlopMaskedRound {
                modulus_ring: ring.clone(),
                w_high_or_full,
                w_low,
            },
        })
    }

    /// Evaluates pure-integer constant-time rejection sampling (`StandardRej1`, `OneTimeSignRej2`, or `BimodalRej0`).
    pub(super) fn evaluate_rejection_sample_impl(
        &self,
        params: EvaluateRejectionSampleParams,
        payload: EvaluateRejectionSamplePayload<'_>,
    ) -> EvaluateRejectionSampleReturn {
        let seed_len = payload.seed.form_descriptor().declared_byte_length();
        if !(MIN_SAMPLER_SEED_BYTE_LENGTH..=MAX_SAMPLER_SEED_BYTE_LENGTH).contains(&seed_len) {
            return Err(AbdlopCommitmentError::SeedByteLengthOutOfBounds {
                min_byte_length: MIN_SAMPLER_SEED_BYTE_LENGTH,
                max_byte_length: MAX_SAMPLER_SEED_BYTE_LENGTH,
                actual_byte_length: seed_len,
            });
        }
        if payload.domain_tag.is_empty() {
            return Err(AbdlopCommitmentError::EmptyDomainTag);
        }
        if payload.domain_tag.len() > MAX_DOMAIN_TAG_BYTE_LENGTH {
            return Err(AbdlopCommitmentError::DomainTagExceedsMaximum {
                max_byte_length: MAX_DOMAIN_TAG_BYTE_LENGTH,
                actual_byte_length: payload.domain_tag.len(),
            });
        }
        if payload.response_z.is_empty() {
            return Err(AbdlopCommitmentError::VectorLengthMismatch {
                expected_length: 1,
                actual_length: 0,
            });
        }
        if payload.response_z.len() > MAX_MODULE_DIMENSION {
            return Err(AbdlopCommitmentError::VectorLengthMismatch {
                expected_length: MAX_MODULE_DIMENSION,
                actual_length: payload.response_z.len(),
            });
        }
        if payload.response_z.len() != payload.shifted_secret_v.len() {
            return Err(AbdlopCommitmentError::VectorLengthMismatch {
                expected_length: payload.response_z.len(),
                actual_length: payload.shifted_secret_v.len(),
            });
        }
        for poly in payload.response_z.iter().chain(payload.shifted_secret_v) {
            if poly.degree() != params.degree {
                return Err(AbdlopCommitmentError::DegreeMismatch {
                    expected_degree: params.degree,
                    actual_degree: poly.degree(),
                });
            }
        }

        let mut shake = Shake::v256();
        shake.update(b"CT-ABDLOP-REJ-SAMPLE-V1");
        shake.update(&[params.mode.tag()]);
        let d_u32 = u32::try_from(params.degree.degree()).unwrap_or(256);
        shake.update(&d_u32.to_be_bytes());
        shake.update(&params.width.numerator().to_be_bytes());
        shake.update(&params.width.denominator().to_be_bytes());
        shake.update(&params.stream_counter.to_be_bytes());
        let tag_len = u32::try_from(payload.domain_tag.len()).unwrap_or(0);
        shake.update(&tag_len.to_be_bytes());
        shake.update(payload.domain_tag);
        let seed_bytes = payload.seed.expose_secret_bytes();
        let seed_len_u32 = u32::try_from(seed_bytes.len()).unwrap_or(0);
        shake.update(&seed_len_u32.to_be_bytes());
        shake.update(seed_bytes);

        let mut draw_bytes = [0_u8; 16];
        shake.squeeze(&mut draw_bytes);
        let u_draw = u128::from_le_bytes(draw_bytes);
        draw_bytes.zeroize();

        let accepted = ct_evaluate_rejection_decision(
            params.mode,
            params.width.numerator(),
            params.width.denominator(),
            payload.response_z,
            payload.shifted_secret_v,
            u_draw,
        );
        if accepted {
            Ok(EvaluateRejectionSampleSuccessReturn { mode: params.mode })
        } else {
            Err(AbdlopCommitmentError::RejectionSampleAborted { mode: params.mode })
        }
    }
}
