//! Online `[MP12]` `complete_sample_d`, single-call `sample_d`, and extended `sample_d_extended` (`R_ext = [R_0; 0_{2 × w}]`)
//! implementations with pre-effect move-only single-use coin and perturbation recovery for [`super::Mp12TrapdoorEngine`].

use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseCommitParams, SingleUseWrapper,
};

use crate::discrete_gaussian::{
    IDiscreteGaussianCapability, SampleGaussianVectorParams, SampleGaussianVectorPayload,
};
use crate::ntt_ring::{
    EmbedSignedParams, EmbedSignedPayload, ILatticeRingCapability, RingAddModParams,
    RingAddModPayload, RingMultiplyParams, RingMultiplyPayload, RingPolynomial, RingSubModParams,
    RingSubModPayload, SignedAddParams, SignedAddPayload, SignedNegacyclicMulParams,
    SignedNegacyclicMulPayload, SignedPolynomial,
};

use super::cholesky_plan::{derive_subseed_wrapper, validate_single_use_sampling_coin};
use super::descriptors::{check_poly_ring_match, validate_a1_columns};
use super::gentrap_and_hints::{descriptor_mismatch_err, validate_domain_tag_and_context};
use super::interface::{
    InternalCoinFramingPayload, Mp12OnlineSampleError, Mp12Perturbation, Mp12SingleUseCoinError,
    Mp12TrapdoorError, Mp12TrapdoorSecret, RecoveredOnlineSampleInputs,
};
use super::interface_ops::{
    CompleteSampleDParams, CompleteSampleDPayload, CompleteSampleDReturn,
    CompleteSampleDSuccessReturn, Mp12TrapdoorEngine, SampleDExtendedParams,
    SampleDExtendedPayload, SampleDExtendedReturn, SampleDExtendedSuccessReturn, SampleDParams,
    SampleDPayload, SampleDReturn, SampleDSuccessReturn, SampleGParams, SampleGPayload,
    SamplePerturbationParams,
};

fn row_elem<T>(slice: &[T], idx: usize, expected_rows: usize) -> Result<&T, Mp12TrapdoorError> {
    slice
        .get(idx)
        .ok_or(Mp12TrapdoorError::MatrixRowCountMismatch {
            expected_rows,
            actual_rows: slice.len(),
        })
}

fn syn_elem(
    slice: &[RingPolynomial],
    idx: usize,
    expected_rows: usize,
) -> Result<&RingPolynomial, Mp12TrapdoorError> {
    slice
        .get(idx)
        .ok_or(Mp12TrapdoorError::SyndromeLengthMismatch {
            expected_rows,
            actual_rows: slice.len(),
        })
}

fn wrap_coin_err(reason: Mp12TrapdoorError, coin: SingleUseWrapper) -> Mp12SingleUseCoinError {
    Mp12SingleUseCoinError {
        reason,
        unconsumed_coin: Box::new(coin),
    }
}

fn wrap_online_err(
    reason: Mp12TrapdoorError,
    perturbation: Mp12Perturbation,
    online_coin: SingleUseWrapper,
) -> Mp12OnlineSampleError {
    Mp12OnlineSampleError {
        reason,
        unconsumed: Box::new(RecoveredOnlineSampleInputs {
            perturbation,
            online_coin,
        }),
    }
}

impl<R, G> Mp12TrapdoorEngine<R, G>
where
    R: ILatticeRingCapability,
    G: IDiscreteGaussianCapability,
{
    pub(super) fn complete_sample_d_from_seed_bytes(
        &self,
        trapdoor: &Mp12TrapdoorSecret,
        perturbation: &Mp12Perturbation,
        syndrome: &[RingPolynomial],
        framing: InternalCoinFramingPayload<'_>,
    ) -> Result<Vec<SignedPolynomial>, Mp12TrapdoorError> {
        let online_coin_bytes = framing.coin_bytes;
        let domain_tag = framing.domain_tag;
        let transcript_context = framing.transcript_context;
        validate_domain_tag_and_context(domain_tag, transcript_context)?;
        let descriptor = trapdoor.descriptor();
        if descriptor != perturbation.descriptor() {
            return Err(descriptor_mismatch_err(
                descriptor,
                perturbation.descriptor(),
            ));
        }
        let nu = descriptor.module_rank();
        if syndrome.len() != nu {
            return Err(Mp12TrapdoorError::SyndromeLengthMismatch {
                expected_rows: nu,
                actual_rows: syndrome.len(),
            });
        }
        let ring = descriptor.ring().clone();
        for poly in syndrome {
            check_poly_ring_match(&ring, poly)?;
        }

        // Adjusted gadget syndrome v = (syndrome - (w_bar + w_gadget)) mod p.
        let mut adjusted_v = Vec::with_capacity(nu);
        for row_idx in 0..nu {
            let u_row = syn_elem(syndrome, row_idx, nu)?;
            let wb_row = row_elem(perturbation.w_bar(), row_idx, nu)?;
            let wg_row = row_elem(perturbation.w_gadget(), row_idx, nu)?;
            let w_sum = self
                .ring_capability
                .add_mod(
                    RingAddModParams { ring: ring.clone() },
                    RingAddModPayload {
                        lhs: wb_row,
                        rhs: wg_row,
                    },
                )
                .map_err(Mp12TrapdoorError::LatticeRing)?
                .sum;
            let v_row = self
                .ring_capability
                .sub_mod(
                    RingSubModParams { ring: ring.clone() },
                    RingSubModPayload {
                        lhs: u_row,
                        rhs: &w_sum,
                    },
                )
                .map_err(Mp12TrapdoorError::LatticeRing)?
                .difference;
            adjusted_v.push(v_row);
        }

        let online_seed = derive_subseed_wrapper(
            online_coin_bytes,
            b"CT-MP12-ONLINE-SAMPLEG-V1",
            descriptor,
            domain_tag,
            transcript_context,
        )?;
        let mut z = self
            .sample_g_impl(
                SampleGParams {
                    descriptor: descriptor.clone(),
                    gadget_width: perturbation.gadget_width(),
                },
                SampleGPayload {
                    syndrome: &adjusted_v,
                    seed: &online_seed,
                    domain_tag,
                    transcript_context,
                },
            )?
            .gadget_preimage;

        // Form preimage = [p_1 + R_0 * z; p_2 + z] in R^{mu_0}.
        let degree = descriptor.degree();
        let two_nu = descriptor.semi_random_columns();
        let w = descriptor.gadget_columns();
        let mu0 = descriptor.base_columns();
        let mut preimage = Vec::with_capacity(mu0);

        for r in 0..two_nu {
            let mut acc = row_elem(perturbation.p1(), r, two_nu)?.clone();
            let r0_row = trapdoor.r0_rows().get(r).map_or(&[][..], Vec::as_slice);
            for col in 0..w {
                let r0_rc =
                    r0_row
                        .get(col)
                        .ok_or(Mp12TrapdoorError::MatrixColumnCountMismatch {
                            row_index: r,
                            expected_columns: w,
                            actual_columns: r0_row.len(),
                        })?;
                let z_c = row_elem(&z, col, w)?;
                let prod = self
                    .ring_capability
                    .signed_negacyclic_mul(
                        SignedNegacyclicMulParams { degree },
                        SignedNegacyclicMulPayload {
                            lhs: r0_rc,
                            rhs: z_c,
                        },
                    )
                    .map_err(Mp12TrapdoorError::LatticeRing)?
                    .product;
                acc = self
                    .ring_capability
                    .signed_add(
                        SignedAddParams { degree },
                        SignedAddPayload {
                            lhs: &acc,
                            rhs: &prod,
                        },
                    )
                    .map_err(Mp12TrapdoorError::LatticeRing)?
                    .sum;
            }
            preimage.push(acc);
        }

        for col in 0..w {
            let p2_c =
                perturbation
                    .p2()
                    .get(col)
                    .ok_or(Mp12TrapdoorError::MatrixRowCountMismatch {
                        expected_rows: w,
                        actual_rows: perturbation.p2().len(),
                    })?;
            let z_c = z
                .get(col)
                .ok_or(Mp12TrapdoorError::MatrixRowCountMismatch {
                    expected_rows: w,
                    actual_rows: z.len(),
                })?;
            let sum = self
                .ring_capability
                .signed_add(
                    SignedAddParams { degree },
                    SignedAddPayload {
                        lhs: p2_c,
                        rhs: z_c,
                    },
                )
                .map_err(Mp12TrapdoorError::LatticeRing)?
                .sum;
            preimage.push(sum);
        }

        z.clear();
        Ok(preimage)
    }

    pub(super) fn complete_sample_d_impl(
        &self,
        _params: CompleteSampleDParams,
        payload: CompleteSampleDPayload<'_>,
    ) -> CompleteSampleDReturn {
        if let Err(reason) = validate_single_use_sampling_coin(&payload.online_coin) {
            return Err(wrap_online_err(
                reason,
                payload.perturbation,
                payload.online_coin,
            ));
        }

        let preimage = match self.complete_sample_d_from_seed_bytes(
            payload.trapdoor,
            &payload.perturbation,
            payload.syndrome,
            InternalCoinFramingPayload {
                coin_bytes: payload.online_coin.expose_secret_bytes(),
                domain_tag: payload.domain_tag,
                transcript_context: payload.transcript_context,
            },
        ) {
            Ok(v) => v,
            Err(reason) => {
                return Err(wrap_online_err(
                    reason,
                    payload.perturbation,
                    payload.online_coin,
                ));
            }
        };

        let commit_receipt = match payload.online_coin.commit(SingleUseCommitParams {
            mode: SingleUseCommitMode::OutputEmission,
        }) {
            Ok(receipt) => receipt,
            Err(commit_err) => {
                return Err(wrap_online_err(
                    Mp12TrapdoorError::SingleUseWrapper(commit_err.reason),
                    payload.perturbation,
                    commit_err.into_unconsumed(),
                ));
            }
        };

        drop(payload.perturbation);
        Ok(CompleteSampleDSuccessReturn {
            preimage,
            commit_receipt,
        })
    }

    pub(super) fn sample_d_from_seed_bytes(
        &self,
        params: SampleDParams,
        parity_matrix: &super::interface::Mp12PublicParityMatrix,
        trapdoor: &Mp12TrapdoorSecret,
        syndrome: &[RingPolynomial],
        framing: InternalCoinFramingPayload<'_>,
    ) -> Result<Vec<SignedPolynomial>, Mp12TrapdoorError> {
        let coin_bytes = framing.coin_bytes;
        let domain_tag = framing.domain_tag;
        let transcript_context = framing.transcript_context;
        validate_domain_tag_and_context(domain_tag, transcript_context)?;
        let descriptor = parity_matrix.descriptor();
        if descriptor != trapdoor.descriptor() {
            return Err(descriptor_mismatch_err(descriptor, trapdoor.descriptor()));
        }
        if parity_matrix.seed_a_bar() != trapdoor.seed_a_bar() {
            return Err(Mp12TrapdoorError::SeedABarMismatch);
        }
        let nu = descriptor.module_rank();
        if syndrome.len() != nu {
            return Err(Mp12TrapdoorError::SyndromeLengthMismatch {
                expected_rows: nu,
                actual_rows: syndrome.len(),
            });
        }
        for poly in syndrome {
            check_poly_ring_match(descriptor.ring(), poly)?;
        }

        let pert_subseed = derive_subseed_wrapper(
            coin_bytes,
            b"CT-MP12-SAMPLED-OFFLINE-V1",
            descriptor,
            domain_tag,
            transcript_context,
        )?;
        let online_subseed = derive_subseed_wrapper(
            coin_bytes,
            b"CT-MP12-SAMPLED-ONLINE-V1",
            descriptor,
            domain_tag,
            transcript_context,
        )?;

        let perturbation = self.sample_perturbation_from_seed_bytes(
            SamplePerturbationParams {
                gadget_width: params.gadget_width,
                target_width: params.target_width,
            },
            parity_matrix,
            trapdoor,
            InternalCoinFramingPayload {
                coin_bytes: pert_subseed.expose_secret_bytes(),
                domain_tag,
                transcript_context,
            },
        )?;
        self.complete_sample_d_from_seed_bytes(
            trapdoor,
            &perturbation,
            syndrome,
            InternalCoinFramingPayload {
                coin_bytes: online_subseed.expose_secret_bytes(),
                domain_tag,
                transcript_context,
            },
        )
    }

    pub(super) fn sample_d_impl(
        &self,
        params: SampleDParams,
        payload: SampleDPayload<'_>,
    ) -> SampleDReturn {
        if let Err(reason) = validate_single_use_sampling_coin(&payload.sampling_coin) {
            return Err(wrap_coin_err(reason, payload.sampling_coin));
        }

        let preimage = match self.sample_d_from_seed_bytes(
            params,
            payload.parity_matrix,
            payload.trapdoor,
            payload.syndrome,
            InternalCoinFramingPayload {
                coin_bytes: payload.sampling_coin.expose_secret_bytes(),
                domain_tag: payload.domain_tag,
                transcript_context: payload.transcript_context,
            },
        ) {
            Ok(v) => v,
            Err(reason) => return Err(wrap_coin_err(reason, payload.sampling_coin)),
        };

        let commit_receipt = match payload.sampling_coin.commit(SingleUseCommitParams {
            mode: SingleUseCommitMode::OutputEmission,
        }) {
            Ok(receipt) => receipt,
            Err(commit_err) => {
                return Err(wrap_coin_err(
                    Mp12TrapdoorError::SingleUseWrapper(commit_err.reason),
                    commit_err.into_unconsumed(),
                ));
            }
        };

        Ok(SampleDSuccessReturn {
            preimage,
            commit_receipt,
        })
    }

    pub(super) fn sample_d_extended_impl(
        &self,
        params: SampleDExtendedParams,
        payload: SampleDExtendedPayload<'_>,
    ) -> SampleDExtendedReturn {
        let check_pre = || -> Result<(), Mp12TrapdoorError> {
            validate_single_use_sampling_coin(&payload.sampling_coin)?;
            validate_domain_tag_and_context(payload.domain_tag, payload.transcript_context)?;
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
            validate_a1_columns(descriptor, payload.a1_columns)?;
            let nu = descriptor.module_rank();
            if payload.syndrome.len() != nu {
                return Err(Mp12TrapdoorError::SyndromeLengthMismatch {
                    expected_rows: nu,
                    actual_rows: payload.syndrome.len(),
                });
            }
            for poly in payload.syndrome {
                check_poly_ring_match(descriptor.ring(), poly)?;
            }
            Ok(())
        };
        if let Err(reason) = check_pre() {
            return Err(wrap_coin_err(reason, payload.sampling_coin));
        }

        let descriptor = payload.parity_matrix.descriptor();
        let nu = descriptor.module_rank();

        let run_extended = || -> Result<Vec<SignedPolynomial>, Mp12TrapdoorError> {
            let coin_bytes = payload.sampling_coin.expose_secret_bytes();
            let hint_seed = derive_subseed_wrapper(
                coin_bytes,
                b"CT-MP12-SAMPLED-EXT-HINT-V1",
                descriptor,
                payload.domain_tag,
                payload.transcript_context,
            )?;
            let base_seed = derive_subseed_wrapper(
                coin_bytes,
                b"CT-MP12-SAMPLED-EXT-BASE-V1",
                descriptor,
                payload.domain_tag,
                payload.transcript_context,
            )?;

            let p_hint = self
                .gaussian_capability
                .sample_gaussian_vector(
                    SampleGaussianVectorParams {
                        degree: descriptor.degree(),
                        width: params.target_width,
                        polynomial_count: 2,
                        stream_counter: 0,
                    },
                    SampleGaussianVectorPayload {
                        seed: &hint_seed,
                        domain_tag: payload.domain_tag,
                        transcript_context: payload.transcript_context,
                    },
                )
                .map_err(Mp12TrapdoorError::DiscreteGaussian)?
                .polynomials;

            let ring = descriptor.ring().clone();
            let ph0 = row_elem(&p_hint, 0, 2)?;
            let ph1 = row_elem(&p_hint, 1, 2)?;
            let ph0_mod = self
                .ring_capability
                .embed_signed(
                    EmbedSignedParams { ring: ring.clone() },
                    EmbedSignedPayload { polynomial: ph0 },
                )
                .map_err(Mp12TrapdoorError::LatticeRing)?
                .polynomial;
            let ph1_mod = self
                .ring_capability
                .embed_signed(
                    EmbedSignedParams { ring: ring.clone() },
                    EmbedSignedPayload { polynomial: ph1 },
                )
                .map_err(Mp12TrapdoorError::LatticeRing)?
                .polynomial;

            let col0 = payload.a1_columns.first().map_or(&[][..], Vec::as_slice);
            let col1 = payload.a1_columns.get(1).map_or(&[][..], Vec::as_slice);
            let mut reduced_syndrome = Vec::with_capacity(nu);
            for row_idx in 0..nu {
                let u_row = syn_elem(payload.syndrome, row_idx, nu)?;
                let a10_row = row_elem(col0, row_idx, nu)?;
                let a11_row = row_elem(col1, row_idx, nu)?;
                let t0 = self
                    .ring_capability
                    .multiply_polynomials(
                        RingMultiplyParams { ring: ring.clone() },
                        RingMultiplyPayload {
                            lhs: a10_row,
                            rhs: &ph0_mod,
                        },
                    )
                    .map_err(Mp12TrapdoorError::LatticeRing)?
                    .product;
                let t1 = self
                    .ring_capability
                    .multiply_polynomials(
                        RingMultiplyParams { ring: ring.clone() },
                        RingMultiplyPayload {
                            lhs: a11_row,
                            rhs: &ph1_mod,
                        },
                    )
                    .map_err(Mp12TrapdoorError::LatticeRing)?
                    .product;
                let hint_sum = self
                    .ring_capability
                    .add_mod(
                        RingAddModParams { ring: ring.clone() },
                        RingAddModPayload { lhs: &t0, rhs: &t1 },
                    )
                    .map_err(Mp12TrapdoorError::LatticeRing)?
                    .sum;
                let u_prime_row = self
                    .ring_capability
                    .sub_mod(
                        RingSubModParams { ring: ring.clone() },
                        RingSubModPayload {
                            lhs: u_row,
                            rhs: &hint_sum,
                        },
                    )
                    .map_err(Mp12TrapdoorError::LatticeRing)?
                    .difference;
                reduced_syndrome.push(u_prime_row);
            }

            let mut extended = self.sample_d_from_seed_bytes(
                SampleDParams {
                    gadget_width: params.gadget_width,
                    target_width: params.target_width,
                },
                payload.parity_matrix,
                payload.trapdoor,
                &reduced_syndrome,
                InternalCoinFramingPayload {
                    coin_bytes: base_seed.expose_secret_bytes(),
                    domain_tag: payload.domain_tag,
                    transcript_context: payload.transcript_context,
                },
            )?;
            extended.extend(p_hint);
            Ok(extended)
        };

        let extended_preimage = match run_extended() {
            Ok(v) => v,
            Err(reason) => return Err(wrap_coin_err(reason, payload.sampling_coin)),
        };

        let commit_receipt = match payload.sampling_coin.commit(SingleUseCommitParams {
            mode: SingleUseCommitMode::OutputEmission,
        }) {
            Ok(receipt) => receipt,
            Err(commit_err) => {
                return Err(wrap_coin_err(
                    Mp12TrapdoorError::SingleUseWrapper(commit_err.reason),
                    commit_err.into_unconsumed(),
                ));
            }
        };

        Ok(SampleDExtendedSuccessReturn {
            extended_preimage,
            commit_receipt,
        })
    }
}
