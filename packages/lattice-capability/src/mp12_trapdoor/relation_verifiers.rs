//! Algebraic `[MP12]` HNF `G`-trapdoor relation (`A_0 * [R_0; I_w] ≡ G mod p`) and 2-column homogeneous kernel-hint
//! relation (`A * z_hint ≡ 0 mod p`) verifiers for [`super::Mp12TrapdoorEngine`].

use crate::discrete_gaussian::IDiscreteGaussianCapability;
use crate::ntt_ring::{
    EmbedSignedParams, EmbedSignedPayload, ILatticeRingCapability, NttForwardParams,
    NttForwardPayload, NttInnerProductParams, NttInnerProductPayload, NttInverseParams,
    NttInversePayload, NttPolynomial, RingAddModParams, RingAddModPayload, RingMultiplyParams,
    RingMultiplyPayload, RingScaleModParams, RingScaleModPayload,
};

use super::gentrap_and_hints::{
    constant_ring_polynomial, descriptor_mismatch_err, validate_transcript_context,
};
use super::interface::{Mp12HintBundleRef, Mp12TrapdoorError};
use super::interface_ops::{
    ExpandABarPrimeParams, ExpandABarPrimePayload, Mp12TrapdoorEngine,
    VerifyHintKernelRelationParams, VerifyHintKernelRelationPayload,
    VerifyHintKernelRelationReturn, VerifyHintKernelRelationSuccessReturn,
    VerifyTrapdoorRelationParams, VerifyTrapdoorRelationPayload, VerifyTrapdoorRelationReturn,
    VerifyTrapdoorRelationSuccessReturn,
};

impl<R, G> Mp12TrapdoorEngine<R, G>
where
    R: ILatticeRingCapability,
    G: IDiscreteGaussianCapability,
{
    pub(super) fn verify_trapdoor_relation_impl(
        &self,
        _params: VerifyTrapdoorRelationParams,
        payload: VerifyTrapdoorRelationPayload<'_>,
    ) -> VerifyTrapdoorRelationReturn {
        let descriptor = payload.parity_matrix.descriptor();
        if descriptor != payload.trapdoor.descriptor() {
            return Err(descriptor_mismatch_err(
                descriptor,
                payload.trapdoor.descriptor(),
            ));
        }
        if payload.parity_matrix.seed_a_bar() != payload.trapdoor.seed_a_bar() {
            return Err(Mp12TrapdoorError::SeedABarMismatch);
        }
        validate_transcript_context(payload.transcript_context)?;

        let expected_abar = self
            .expand_a_bar_prime_impl(
                ExpandABarPrimeParams {
                    descriptor: descriptor.clone(),
                },
                ExpandABarPrimePayload {
                    seed_a_bar: payload.parity_matrix.seed_a_bar(),
                    transcript_context: payload.transcript_context,
                },
            )?
            .a_bar_prime_rows;

        let nu = descriptor.module_rank();
        for row_index in 0..nu {
            let actual_row = payload
                .parity_matrix
                .a_bar_prime_row(row_index)
                .unwrap_or(&[]);
            let expected_row = expected_abar.get(row_index).map_or(&[][..], Vec::as_slice);
            for col_index in 0..nu {
                if actual_row.get(col_index) != expected_row.get(col_index) {
                    return Err(Mp12TrapdoorError::TrapdoorRelationInvalid {
                        row_index,
                        col_index,
                    });
                }
            }
        }

        let ring = descriptor.ring().clone();
        let tau = descriptor.gadget_digits();
        let w = descriptor.gadget_columns();
        let zero_poly = constant_ring_polynomial(&ring, 0)?;

        let mut abar_ntt: Vec<Vec<NttPolynomial>> = Vec::with_capacity(nu);
        for row in payload.parity_matrix.a_bar_prime_rows() {
            let mut ntt_row = Vec::with_capacity(nu);
            for entry in row {
                let ntt = self
                    .ring_capability
                    .ntt_forward(
                        NttForwardParams { ring: ring.clone() },
                        NttForwardPayload { polynomial: entry },
                    )
                    .map_err(Mp12TrapdoorError::LatticeRing)?
                    .ntt_polynomial;
                ntt_row.push(ntt);
            }
            abar_ntt.push(ntt_row);
        }

        let mut r0_bot_col_ntt: Vec<Vec<NttPolynomial>> = Vec::with_capacity(w);
        for col_idx in 0..w {
            let mut col_ntt = Vec::with_capacity(nu);
            for bot_idx in 0..nu {
                let r0_poly = payload
                    .trapdoor
                    .r0_rows()
                    .get(nu.saturating_add(bot_idx))
                    .and_then(|r| r.get(col_idx))
                    .ok_or(Mp12TrapdoorError::MatrixColumnCountMismatch {
                        row_index: nu.saturating_add(bot_idx),
                        expected_columns: w,
                        actual_columns: 0,
                    })?;
                let emb = self
                    .ring_capability
                    .embed_signed(
                        EmbedSignedParams { ring: ring.clone() },
                        EmbedSignedPayload {
                            polynomial: r0_poly,
                        },
                    )
                    .map_err(Mp12TrapdoorError::LatticeRing)?
                    .polynomial;
                let ntt = self
                    .ring_capability
                    .ntt_forward(
                        NttForwardParams { ring: ring.clone() },
                        NttForwardPayload { polynomial: &emb },
                    )
                    .map_err(Mp12TrapdoorError::LatticeRing)?
                    .ntt_polynomial;
                col_ntt.push(ntt);
            }
            r0_bot_col_ntt.push(col_ntt);
        }

        for row_index in 0..nu {
            let abar_row_ntt = abar_ntt.get(row_index).map_or(&[][..], Vec::as_slice);
            let agad_row = payload.parity_matrix.a_gadget_row(row_index).unwrap_or(&[]);
            for col_index in 0..w {
                let bot_col_ntt = r0_bot_col_ntt.get(col_index).map_or(&[][..], Vec::as_slice);
                let inner_ntt = self
                    .ring_capability
                    .ntt_inner_product(
                        NttInnerProductParams { ring: ring.clone() },
                        NttInnerProductPayload {
                            lhs: abar_row_ntt,
                            rhs: bot_col_ntt,
                        },
                    )
                    .map_err(Mp12TrapdoorError::LatticeRing)?
                    .inner_product;
                let prod_bot = self
                    .ring_capability
                    .ntt_inverse(
                        NttInverseParams { ring: ring.clone() },
                        NttInversePayload {
                            ntt_polynomial: &inner_ntt,
                        },
                    )
                    .map_err(Mp12TrapdoorError::LatticeRing)?
                    .polynomial;
                let top_signed = payload
                    .trapdoor
                    .r0_rows()
                    .get(row_index)
                    .and_then(|r| r.get(col_index))
                    .ok_or(Mp12TrapdoorError::MatrixColumnCountMismatch {
                        row_index,
                        expected_columns: w,
                        actual_columns: 0,
                    })?;
                let top_ring = self
                    .ring_capability
                    .embed_signed(
                        EmbedSignedParams { ring: ring.clone() },
                        EmbedSignedPayload {
                            polynomial: top_signed,
                        },
                    )
                    .map_err(Mp12TrapdoorError::LatticeRing)?
                    .polynomial;
                let abar_r0 = self
                    .ring_capability
                    .add_mod(
                        RingAddModParams { ring: ring.clone() },
                        RingAddModPayload {
                            lhs: &top_ring,
                            rhs: &prod_bot,
                        },
                    )
                    .map_err(Mp12TrapdoorError::LatticeRing)?
                    .sum;
                let agad_entry = agad_row.get(col_index).unwrap_or(&zero_poly);
                let lhs_entry = self
                    .ring_capability
                    .add_mod(
                        RingAddModParams { ring: ring.clone() },
                        RingAddModPayload {
                            lhs: &abar_r0,
                            rhs: agad_entry,
                        },
                    )
                    .map_err(Mp12TrapdoorError::LatticeRing)?
                    .sum;

                let block_idx = col_index.checked_div(tau).unwrap_or(0);
                let digit_idx = col_index.checked_rem(tau).unwrap_or(0);
                let expected_g = if block_idx == row_index {
                    let pow_val = descriptor
                        .gadget_powers()
                        .get(digit_idx)
                        .copied()
                        .unwrap_or(0);
                    constant_ring_polynomial(&ring, pow_val)?
                } else {
                    zero_poly.clone()
                };
                if lhs_entry != expected_g {
                    return Err(Mp12TrapdoorError::TrapdoorRelationInvalid {
                        row_index,
                        col_index,
                    });
                }
            }
        }

        Ok(VerifyTrapdoorRelationSuccessReturn {
            verified_columns: w,
        })
    }

    pub(super) fn verify_hint_kernel_relation_impl(
        &self,
        _params: VerifyHintKernelRelationParams,
        payload: VerifyHintKernelRelationPayload<'_>,
    ) -> VerifyHintKernelRelationReturn {
        let descriptor = payload.parity_matrix.descriptor();
        if descriptor != payload.hint_bundle.descriptor() {
            return Err(descriptor_mismatch_err(
                descriptor,
                payload.hint_bundle.descriptor(),
            ));
        }
        let nu = descriptor.module_rank();
        let ring = descriptor.ring().clone();
        let zero_poly = constant_ring_polynomial(&ring, 0)?;

        match payload.hint_bundle {
            Mp12HintBundleRef::ErasedRz(erased) => {
                let a0_ztop =
                    self.eval_a0_times_signed_vector_ntt(payload.parity_matrix, erased.z_top())?;
                let m2_mod = self
                    .ring_capability
                    .embed_signed(
                        EmbedSignedParams { ring: ring.clone() },
                        EmbedSignedPayload {
                            polynomial: erased.m2(),
                        },
                    )
                    .map_err(Mp12TrapdoorError::LatticeRing)?
                    .polynomial;
                let col0 = erased.a1_column(0).unwrap_or(&[]);
                let col1 = erased.a1_column(1).unwrap_or(&[]);
                for row_index in 0..nu {
                    let base_row = a0_ztop.get(row_index).unwrap_or(&zero_poly);
                    let a1_0 = col0.get(row_index).unwrap_or(&zero_poly);
                    let a1_1 = col1.get(row_index).unwrap_or(&zero_poly);
                    let two_a1_0 = self
                        .ring_capability
                        .scale_mod(
                            RingScaleModParams {
                                ring: ring.clone(),
                                scalar: 2,
                            },
                            RingScaleModPayload { polynomial: a1_0 },
                        )
                        .map_err(Mp12TrapdoorError::LatticeRing)?
                        .scaled;
                    let a1_1_m2 = self
                        .ring_capability
                        .multiply_polynomials(
                            RingMultiplyParams { ring: ring.clone() },
                            RingMultiplyPayload {
                                lhs: a1_1,
                                rhs: &m2_mod,
                            },
                        )
                        .map_err(Mp12TrapdoorError::LatticeRing)?
                        .product;
                    let sum01 = self
                        .ring_capability
                        .add_mod(
                            RingAddModParams { ring: ring.clone() },
                            RingAddModPayload {
                                lhs: base_row,
                                rhs: &two_a1_0,
                            },
                        )
                        .map_err(Mp12TrapdoorError::LatticeRing)?
                        .sum;
                    let total = self
                        .ring_capability
                        .add_mod(
                            RingAddModParams { ring: ring.clone() },
                            RingAddModPayload {
                                lhs: &sum01,
                                rhs: &a1_1_m2,
                            },
                        )
                        .map_err(Mp12TrapdoorError::LatticeRing)?
                        .sum;
                    if total != zero_poly {
                        return Err(Mp12TrapdoorError::HintKernelRelationInvalid { row_index });
                    }
                }
            }
            Mp12HintBundleRef::PlantedBezout(bezout) => {
                let a0_dtilde =
                    self.eval_a0_times_signed_vector_ntt(payload.parity_matrix, bezout.d_tilde())?;
                let opfg_mod = self
                    .ring_capability
                    .embed_signed(
                        EmbedSignedParams { ring: ring.clone() },
                        EmbedSignedPayload {
                            polynomial: bezout.bezout_one_plus_fg(),
                        },
                    )
                    .map_err(Mp12TrapdoorError::LatticeRing)?
                    .polynomial;
                let f_mod = self
                    .ring_capability
                    .embed_signed(
                        EmbedSignedParams { ring: ring.clone() },
                        EmbedSignedPayload {
                            polynomial: bezout.bezout_f(),
                        },
                    )
                    .map_err(Mp12TrapdoorError::LatticeRing)?
                    .polynomial;
                let col0 = bezout.a1_column(0).unwrap_or(&[]);
                let col1 = bezout.a1_column(1).unwrap_or(&[]);
                for row_index in 0..nu {
                    let base_row = a0_dtilde.get(row_index).unwrap_or(&zero_poly);
                    let a1_0 = col0.get(row_index).unwrap_or(&zero_poly);
                    let a1_1 = col1.get(row_index).unwrap_or(&zero_poly);
                    let term0 = self
                        .ring_capability
                        .multiply_polynomials(
                            RingMultiplyParams { ring: ring.clone() },
                            RingMultiplyPayload {
                                lhs: a1_0,
                                rhs: &opfg_mod,
                            },
                        )
                        .map_err(Mp12TrapdoorError::LatticeRing)?
                        .product;
                    let term1 = self
                        .ring_capability
                        .multiply_polynomials(
                            RingMultiplyParams { ring: ring.clone() },
                            RingMultiplyPayload {
                                lhs: a1_1,
                                rhs: &f_mod,
                            },
                        )
                        .map_err(Mp12TrapdoorError::LatticeRing)?
                        .product;
                    let sum01 = self
                        .ring_capability
                        .add_mod(
                            RingAddModParams { ring: ring.clone() },
                            RingAddModPayload {
                                lhs: base_row,
                                rhs: &term0,
                            },
                        )
                        .map_err(Mp12TrapdoorError::LatticeRing)?
                        .sum;
                    let total = self
                        .ring_capability
                        .add_mod(
                            RingAddModParams { ring: ring.clone() },
                            RingAddModPayload {
                                lhs: &sum01,
                                rhs: &term1,
                            },
                        )
                        .map_err(Mp12TrapdoorError::LatticeRing)?
                        .sum;
                    if total != zero_poly {
                        return Err(Mp12TrapdoorError::HintKernelRelationInvalid { row_index });
                    }
                }
            }
        }

        Ok(VerifyHintKernelRelationSuccessReturn { verified_rows: nu })
    }
}
