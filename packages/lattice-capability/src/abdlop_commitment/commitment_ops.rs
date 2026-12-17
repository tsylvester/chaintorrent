//! `ABDLOP` public-matrix expansion, role-separated randomness/mask sampling, and Ajtai NTT linear-combination
//! helpers on [`super::AbdlopCommitmentEngine`].

use tiny_keccak::{CShake, Hasher, Xof};

use crate::discrete_gaussian::{
    IDiscreteGaussianCapability, MAX_DOMAIN_TAG_BYTE_LENGTH, SampleCbd2VectorParams,
    SampleCbd2VectorPayload, SampleGaussianVectorParams, SampleGaussianVectorPayload,
    SampleUniformTernaryVectorParams, SampleUniformTernaryVectorPayload,
};
use crate::ntt_ring::{ILatticeRingCapability, SignedPolynomial};

use super::interface::{
    AbdlopCommitmentEngine, AbdlopCommitmentEngineConstructorParams, AbdlopCommitmentError,
    AbdlopModulusRingSource, AbdlopParameterSet, AbdlopPublicMatrix, AbdlopRingElement,
    AbdlopSampledMasks,
};
use super::interface_ops::{
    ExpandPublicMatrixParams, ExpandPublicMatrixPayload, ExpandPublicMatrixReturn,
    ExpandPublicMatrixSuccessReturn, SampleAbdlopMasksParams, SampleAbdlopMasksPayload,
    SampleAbdlopMasksReturn, SampleAbdlopMasksSuccessReturn,
};
use super::ring_helpers::{
    add_ring_elements, embed_signed_element, ntt_forward_element, ntt_inner_product_to_element,
    squeeze_ring_element,
};

impl<R: ILatticeRingCapability, G: IDiscreteGaussianCapability> AbdlopCommitmentEngine<R, G> {
    /// Constructs a stateless deterministic [`AbdlopCommitmentEngine`] over `ring_capability` and `gaussian_capability`.
    #[must_use]
    pub fn new(params: AbdlopCommitmentEngineConstructorParams<R, G>) -> Self {
        Self {
            ring_capability: params.ring_capability,
            gaussian_capability: params.gaussian_capability,
        }
    }

    /// Expands public matrices `(A_1, A'_2, B_1)` and precomputes NTT representations.
    pub(super) fn expand_public_matrix_impl(
        &self,
        params: ExpandPublicMatrixParams,
        payload: ExpandPublicMatrixPayload<'_>,
    ) -> ExpandPublicMatrixReturn {
        if payload.domain_tag.is_empty() {
            return Err(AbdlopCommitmentError::EmptyDomainTag);
        }
        if payload.domain_tag.len() > MAX_DOMAIN_TAG_BYTE_LENGTH {
            return Err(AbdlopCommitmentError::DomainTagExceedsMaximum {
                max_byte_length: MAX_DOMAIN_TAG_BYTE_LENGTH,
                actual_byte_length: payload.domain_tag.len(),
            });
        }

        let abdlop = &params.abdlop;
        let ring = abdlop.modulus_ring();
        let mut cshake = CShake::v256(b"", b"CT-ABDLOP-MATRIX-V1");
        cshake.update(&[abdlop.regime().tag()]);
        let d_u32 = u32::try_from(ring.degree().degree()).unwrap_or(256);
        cshake.update(&d_u32.to_be_bytes());
        match ring.source() {
            AbdlopModulusRingSource::SinglePrime(r) => {
                cshake.update(&[0_u8]);
                cshake.update(&r.modulus().to_be_bytes());
            }
            AbdlopModulusRingSource::CompositeCrt(crt) => {
                cshake.update(&[1_u8]);
                cshake.update(&crt.primary_ring().modulus().to_be_bytes());
                cshake.update(&crt.auxiliary_ring().modulus().to_be_bytes());
            }
        }
        cshake.update(
            &u32::try_from(abdlop.ajtai_rows_n())
                .unwrap_or(0)
                .to_be_bytes(),
        );
        cshake.update(
            &u32::try_from(abdlop.ajtai_cols_m1())
                .unwrap_or(0)
                .to_be_bytes(),
        );
        cshake.update(
            &u32::try_from(abdlop.bdlop_rows_ell())
                .unwrap_or(0)
                .to_be_bytes(),
        );
        cshake.update(
            &u32::try_from(abdlop.randomness_cols_m2())
                .unwrap_or(0)
                .to_be_bytes(),
        );
        let tag_len = u32::try_from(payload.domain_tag.len()).unwrap_or(0);
        cshake.update(&tag_len.to_be_bytes());
        cshake.update(payload.domain_tag);
        cshake.update(&params.matrix_seed);

        let n = abdlop.ajtai_rows_n();
        let m1 = abdlop.ajtai_cols_m1();
        let ell = abdlop.bdlop_rows_ell();
        let m2_head = abdlop.randomness_cols_m2().saturating_sub(n);

        let mut a1_rows = Vec::with_capacity(n);
        let mut a1_ntt_rows = Vec::with_capacity(n);
        for _ in 0..n {
            let mut row = Vec::with_capacity(m1);
            let mut ntt_row = Vec::with_capacity(m1);
            for _ in 0..m1 {
                let el = squeeze_ring_element(&mut cshake, ring)?;
                ntt_row.push(ntt_forward_element(&self.ring_capability, &el)?);
                row.push(el);
            }
            a1_rows.push(row);
            a1_ntt_rows.push(ntt_row);
        }

        let mut a2_prime_rows = Vec::with_capacity(n);
        let mut a2_prime_ntt_rows = Vec::with_capacity(n);
        for _ in 0..n {
            let mut row = Vec::with_capacity(m2_head);
            let mut ntt_row = Vec::with_capacity(m2_head);
            for _ in 0..m2_head {
                let el = squeeze_ring_element(&mut cshake, ring)?;
                ntt_row.push(ntt_forward_element(&self.ring_capability, &el)?);
                row.push(el);
            }
            a2_prime_rows.push(row);
            a2_prime_ntt_rows.push(ntt_row);
        }

        let mut b1_rows = Vec::with_capacity(ell);
        let mut b1_ntt_rows = Vec::with_capacity(ell);
        for _ in 0..ell {
            let mut row = Vec::with_capacity(m2_head);
            let mut ntt_row = Vec::with_capacity(m2_head);
            for _ in 0..m2_head {
                let el = squeeze_ring_element(&mut cshake, ring)?;
                ntt_row.push(ntt_forward_element(&self.ring_capability, &el)?);
                row.push(el);
            }
            b1_rows.push(row);
            b1_ntt_rows.push(ntt_row);
        }

        Ok(ExpandPublicMatrixSuccessReturn {
            matrix: AbdlopPublicMatrix {
                parameters: params.abdlop,
                a1_rows,
                a2_prime_rows,
                b1_rows,
                a1_ntt_rows,
                a2_prime_ntt_rows,
                b1_ntt_rows,
            },
        })
    }

    /// Derives a collision-free `32`-byte role-separated domain tag when `domain_tag` is within valid `1..=256` bounds.
    fn role_domain_tag(role: u8, caller_tag: &[u8]) -> Option<[u8; 32]> {
        if caller_tag.is_empty() || caller_tag.len() > MAX_DOMAIN_TAG_BYTE_LENGTH {
            return None;
        }
        let mut cshake = CShake::v256(b"", b"CT-ABDLOP-MASK-ROLE-TAG-V1");
        cshake.update(&[role]);
        let len_u32 = u32::try_from(caller_tag.len()).unwrap_or(0);
        cshake.update(&len_u32.to_be_bytes());
        cshake.update(caller_tag);
        let mut out = [0_u8; 32];
        cshake.squeeze(&mut out);
        Some(out)
    }

    /// Deterministically samples `(s_2, y_1, y_2, y^{(e)})` under distinct role-framed domain tags.
    pub(super) fn sample_abdlop_randomness_and_masks_impl(
        &self,
        params: SampleAbdlopMasksParams,
        payload: SampleAbdlopMasksPayload<'_>,
    ) -> SampleAbdlopMasksReturn {
        let abdlop = &params.abdlop;
        let degree = abdlop.modulus_ring().degree();
        let d = degree.degree();
        let base_counter = params.stream_counter.wrapping_mul(4);

        let tag_s2 = Self::role_domain_tag(1, payload.domain_tag);
        let s2_slice = tag_s2
            .as_ref()
            .map_or(payload.domain_tag, |arr| arr.as_slice());
        let mut s2 = if abdlop.randomness_bound_nu() == 1 {
            self.gaussian_capability
                .sample_uniform_ternary_vector(
                    SampleUniformTernaryVectorParams {
                        degree,
                        polynomial_count: abdlop.randomness_cols_m2(),
                        stream_counter: base_counter,
                    },
                    SampleUniformTernaryVectorPayload {
                        seed: payload.seed,
                        domain_tag: s2_slice,
                        transcript_context: payload.transcript_context,
                    },
                )
                .map_err(AbdlopCommitmentError::DiscreteGaussian)?
                .polynomials
        } else {
            self.gaussian_capability
                .sample_cbd2_vector(
                    SampleCbd2VectorParams {
                        degree,
                        polynomial_count: abdlop.randomness_cols_m2(),
                        stream_counter: base_counter,
                    },
                    SampleCbd2VectorPayload {
                        seed: payload.seed,
                        domain_tag: s2_slice,
                        transcript_context: payload.transcript_context,
                    },
                )
                .map_err(AbdlopCommitmentError::DiscreteGaussian)?
                .polynomials
        };

        let tag_y1 = Self::role_domain_tag(2, payload.domain_tag);
        let y1_slice = tag_y1
            .as_ref()
            .map_or(payload.domain_tag, |arr| arr.as_slice());
        let mut y1 = match self.gaussian_capability.sample_gaussian_vector(
            SampleGaussianVectorParams {
                degree,
                width: abdlop.stdev_s1(),
                polynomial_count: abdlop.ajtai_cols_m1(),
                stream_counter: base_counter.wrapping_add(1),
            },
            SampleGaussianVectorPayload {
                seed: payload.seed,
                domain_tag: y1_slice,
                transcript_context: payload.transcript_context,
            },
        ) {
            Ok(ok) => ok.polynomials,
            Err(err) => {
                s2.clear();
                return Err(AbdlopCommitmentError::DiscreteGaussian(err));
            }
        };

        let tag_y2 = Self::role_domain_tag(3, payload.domain_tag);
        let y2_slice = tag_y2
            .as_ref()
            .map_or(payload.domain_tag, |arr| arr.as_slice());
        let mut y2 = match self.gaussian_capability.sample_gaussian_vector(
            SampleGaussianVectorParams {
                degree,
                width: abdlop.stdev_s2(),
                polynomial_count: abdlop.randomness_cols_m2(),
                stream_counter: base_counter.wrapping_add(2),
            },
            SampleGaussianVectorPayload {
                seed: payload.seed,
                domain_tag: y2_slice,
                transcript_context: payload.transcript_context,
            },
        ) {
            Ok(ok) => ok.polynomials,
            Err(err) => {
                s2.clear();
                y1.clear();
                return Err(AbdlopCommitmentError::DiscreteGaussian(err));
            }
        };

        let tag_ye = Self::role_domain_tag(4, payload.domain_tag);
        let ye_slice = tag_ye
            .as_ref()
            .map_or(payload.domain_tag, |arr| arr.as_slice());
        let ye_count = abdlop.projection_rows().checked_div(d).unwrap_or(1);
        let ye = match self.gaussian_capability.sample_gaussian_vector(
            SampleGaussianVectorParams {
                degree,
                width: abdlop.stdev_projection(),
                polynomial_count: ye_count,
                stream_counter: base_counter.wrapping_add(3),
            },
            SampleGaussianVectorPayload {
                seed: payload.seed,
                domain_tag: ye_slice,
                transcript_context: payload.transcript_context,
            },
        ) {
            Ok(ok) => ok.polynomials,
            Err(err) => {
                s2.clear();
                y1.clear();
                y2.clear();
                return Err(AbdlopCommitmentError::DiscreteGaussian(err));
            }
        };

        Ok(SampleAbdlopMasksSuccessReturn {
            masks: AbdlopSampledMasks {
                degree,
                s2,
                y1,
                y2,
                ye,
            },
        })
    }

    /// Validates matrix parameter equality against `expected`.
    pub(super) fn check_matrix_matches_abdlop(
        matrix: &AbdlopPublicMatrix,
        expected: &AbdlopParameterSet,
    ) -> Result<(), AbdlopCommitmentError> {
        if matrix.parameters() != expected {
            if matrix.parameters().modulus_ring() != expected.modulus_ring() {
                return Err(AbdlopCommitmentError::ModulusRingMismatch {
                    expected_degree: expected.modulus_ring().degree(),
                    expected_modulus: expected.modulus_ring().modulus(),
                    actual_degree: matrix.parameters().modulus_ring().degree(),
                    actual_modulus: matrix.parameters().modulus_ring().modulus(),
                });
            }
            return Err(AbdlopCommitmentError::MatrixDimensionMismatch {
                expected_rows: expected
                    .ajtai_rows_n()
                    .saturating_add(expected.bdlop_rows_ell()),
                expected_columns: expected.ajtai_cols_m1().saturating_add(
                    expected
                        .randomness_cols_m2()
                        .saturating_sub(expected.ajtai_rows_n()),
                ),
                actual_rows: matrix
                    .parameters()
                    .ajtai_rows_n()
                    .saturating_add(matrix.parameters().bdlop_rows_ell()),
                actual_columns: matrix.parameters().ajtai_cols_m1().saturating_add(
                    matrix
                        .parameters()
                        .randomness_cols_m2()
                        .saturating_sub(matrix.parameters().ajtai_rows_n()),
                ),
            });
        }
        Ok(())
    }

    /// Evaluates `t_A = A_1 u_1 + A'_2 u_{2,1} + u_{2,2} mod q` across all `n` Ajtai rows.
    pub(super) fn compute_ajtai_linear_combination(
        &self,
        matrix: &AbdlopPublicMatrix,
        u1: &[SignedPolynomial],
        u2: &[SignedPolynomial],
    ) -> Result<Vec<AbdlopRingElement>, AbdlopCommitmentError> {
        let abdlop = matrix.parameters();
        let ring = abdlop.modulus_ring();
        let n = abdlop.ajtai_rows_n();
        let head_len = abdlop.randomness_cols_m2().saturating_sub(n);

        let mut u1_ntt = Vec::with_capacity(u1.len());
        for poly in u1 {
            let el = embed_signed_element(&self.ring_capability, ring, poly)?;
            u1_ntt.push(ntt_forward_element(&self.ring_capability, &el)?);
        }
        let mut u21_ntt = Vec::with_capacity(head_len);
        for poly in u2.iter().take(head_len) {
            let el = embed_signed_element(&self.ring_capability, ring, poly)?;
            u21_ntt.push(ntt_forward_element(&self.ring_capability, &el)?);
        }

        let mut rows_out = Vec::with_capacity(n);
        for row_idx in 0..n {
            let a1_ntt = matrix
                .a1_ntt_rows
                .get(row_idx)
                .map_or(&[][..], Vec::as_slice);
            let a2_ntt = matrix
                .a2_prime_ntt_rows
                .get(row_idx)
                .map_or(&[][..], Vec::as_slice);
            let term1 = ntt_inner_product_to_element(&self.ring_capability, ring, a1_ntt, &u1_ntt)?;
            let term2 =
                ntt_inner_product_to_element(&self.ring_capability, ring, a2_ntt, &u21_ntt)?;
            let sum12 = add_ring_elements(&self.ring_capability, ring, &term1, &term2)?;
            let tail_poly = &u2[head_len.saturating_add(row_idx)];
            let term3 = embed_signed_element(&self.ring_capability, ring, tail_poly)?;
            rows_out.push(add_ring_elements(
                &self.ring_capability,
                ring,
                &sum12,
                &term3,
            )?);
        }
        Ok(rows_out)
    }
}
