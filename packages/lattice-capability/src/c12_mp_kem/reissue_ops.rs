//! `∞`-hop 1D coset `reissue` (`ErasedRzLinearHint` and `PlantedBezoutHint` with `CD-08` grant gating) and
//! `reissue_single_use_credential` implementations for [`super::C12MpKemEngine`].

use boundary_wrappers::secret_wrapper::SecretWrapper;
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseCommitParams, SingleUseCommitReceipt, SingleUseWrapper,
};

use crate::discrete_gaussian::{
    IDiscreteGaussianCapability, RationalCosetCenter, RationalCosetCenterConstructorParams,
    SampleCosetPolynomialParams, SampleCosetPolynomialPayload,
};
use crate::mp12_trapdoor::IMp12TrapdoorCapability;
use crate::ntt_ring::{
    CyclotomicDegree, ILatticeRingCapability, SignedAddParams, SignedAddPayload,
    SignedNegacyclicMulParams, SignedNegacyclicMulPayload, SignedPolynomial,
};

use super::cyclotomic_bezout_q30::project_bezout_coset_centers_q30;
use super::interface::{
    C12MpCredential, C12MpCredentialConstructorParams, C12MpEvaluatedInvariants, C12MpKemError,
    C12MpParameterDescriptor, C12MpPublicHint, C12MpPublicParameters, C12MpReissuePurpose,
    C12MpReissueRecoveryError, C12MpReissueRecoveryErrorConstructorParams, C12MpTransferWitness,
    C12MpTransferWitnessConstructorParams, InternalCosetCentersReturn, InternalReissueBundle,
    InternalReissueBundleReturn, InternalSignedPolyReturn, RecoveredReissueInputs,
};
use super::interface_ops::{
    C12MpKemEngine, CheckCredentialParams, CheckCredentialPayload,
    InspectSingleUseCredentialERestParams, InspectSingleUseCredentialERestPayload,
    ReissueCredentialParams, ReissueCredentialPayload, ReissueCredentialReturn,
    ReissueCredentialSuccessReturn, ReissueSingleUseCredentialParams,
    ReissueSingleUseCredentialPayload, ReissueSingleUseCredentialReturn,
    ReissueSingleUseCredentialSuccessReturn,
};
use super::issue_and_reissue::coin_refusal;
use super::secret_containers::{
    ct_eq_signed_poly, ct_eq_signed_poly_slice, is_signed_poly_all_zero_ct,
};
use super::setup_and_check::{derive_kem_subseed_wrapper, validate_coin_and_framing};

fn reissue_pair_refusal(
    reason: C12MpKemError,
    single_use_credential: SingleUseWrapper,
    reissue_coin: SingleUseWrapper,
) -> C12MpReissueRecoveryError {
    C12MpReissueRecoveryError::new(C12MpReissueRecoveryErrorConstructorParams {
        reason,
        unconsumed: RecoveredReissueInputs {
            single_use_credential,
            reissue_coin,
        },
    })
}

fn build_erased_rz_coset_centers(b1: &SignedPolynomial) -> InternalCosetCentersReturn {
    let mut centers = Vec::with_capacity(b1.coefficients().len());
    for &coeff in b1.coefficients() {
        let neg_num = i128::from(coeff).saturating_neg();
        let center = RationalCosetCenter::try_new(RationalCosetCenterConstructorParams {
            numerator: neg_num,
            denominator: 2_u64,
        })
        .map_err(C12MpKemError::DiscreteGaussian)?;
        centers.push(center);
    }
    Ok(centers)
}

fn exact_z_invariants_conserved_ct(
    before: &C12MpEvaluatedInvariants,
    after: &C12MpEvaluatedInvariants,
) -> bool {
    match (before, after) {
        (
            C12MpEvaluatedInvariants::ErasedRz {
                phi1: b_p1,
                phi2: b_p2,
                ..
            },
            C12MpEvaluatedInvariants::ErasedRz {
                phi1: a_p1,
                phi2: a_p2,
                ..
            },
        ) => bool::from(ct_eq_signed_poly_slice(b_p1, a_p1) & ct_eq_signed_poly(b_p2, a_p2)),
        (
            C12MpEvaluatedInvariants::PlantedBezout { w_perp: b_w, .. },
            C12MpEvaluatedInvariants::PlantedBezout { w_perp: a_w, .. },
        ) => bool::from(ct_eq_signed_poly_slice(b_w, a_w)),
        (
            C12MpEvaluatedInvariants::ErasedRz { .. },
            C12MpEvaluatedInvariants::PlantedBezout { .. },
        )
        | (
            C12MpEvaluatedInvariants::PlantedBezout { .. },
            C12MpEvaluatedInvariants::ErasedRz { .. },
        ) => false,
    }
}

impl<R, G, T> C12MpKemEngine<R, G, T>
where
    R: ILatticeRingCapability,
    G: IDiscreteGaussianCapability,
    T: IMp12TrapdoorCapability,
{
    fn sample_nonzero_coset_perturbation(
        &self,
        seed: &SecretWrapper,
        descriptor: &C12MpParameterDescriptor,
        centers: &[RationalCosetCenter],
        transcript_context: &[u8],
    ) -> InternalSignedPolyReturn {
        let mut counter: u64 = 0;
        loop {
            let poly = self
                .gaussian_capability
                .sample_coset_polynomial(
                    SampleCosetPolynomialParams {
                        degree: CyclotomicDegree::Primary256,
                        width: descriptor.reissue_width(),
                        stream_counter: counter,
                    },
                    SampleCosetPolynomialPayload {
                        seed,
                        domain_tag: b"CT-C12-MP-REISSUE-COSET-R-V1",
                        transcript_context,
                        coset_centers: centers,
                    },
                )
                .map_err(C12MpKemError::DiscreteGaussian)?
                .polynomial;
            if !bool::from(is_signed_poly_all_zero_ct(&poly)) {
                return Ok(poly);
            }
            counter = counter.saturating_add(1);
        }
    }

    pub(super) fn reissue_impl(
        &self,
        params: ReissueCredentialParams,
        payload: ReissueCredentialPayload<'_>,
    ) -> ReissueCredentialReturn {
        let expected_scope = payload.public_parameters.identity_scope();
        if params.identity_scope != expected_scope {
            return Err(coin_refusal(
                C12MpKemError::IdentityScopeMismatch {
                    expected_scope,
                    actual_scope: params.identity_scope,
                },
                payload.reissue_coin,
            ));
        }
        if params.purpose == C12MpReissuePurpose::HolderAssistedGrant
            && !params.identity_scope.admits_holder_assisted_grant()
        {
            return Err(coin_refusal(
                C12MpKemError::HolderAssistedGrantRefusedForScope {
                    scope: params.identity_scope,
                },
                payload.reissue_coin,
            ));
        }
        if payload.public_parameters.descriptor() != payload.credential.descriptor() {
            return Err(coin_refusal(
                C12MpKemError::ParameterDescriptorMismatch,
                payload.reissue_coin,
            ));
        }
        if let Err(reason) = validate_coin_and_framing(
            &payload.reissue_coin,
            payload.domain_tag,
            payload.transcript_context,
        ) {
            return Err(coin_refusal(reason, payload.reissue_coin));
        }

        let bundle = match self.reissue_from_coin_bytes(
            payload.public_parameters,
            payload.credential,
            payload.reissue_coin.expose_secret_bytes(),
            payload.domain_tag,
            payload.transcript_context,
        ) {
            Ok(b) => b,
            Err(reason) => return Err(coin_refusal(reason, payload.reissue_coin)),
        };

        let commit_receipt = match payload.reissue_coin.commit(SingleUseCommitParams {
            mode: SingleUseCommitMode::OutputEmission,
        }) {
            Ok(receipt) => receipt,
            Err(commit_err) => {
                drop(bundle.credential);
                drop(bundle.transfer_witness);
                return Err(coin_refusal(
                    C12MpKemError::SingleUseWrapper(commit_err.reason),
                    commit_err.into_unconsumed(),
                ));
            }
        };

        Ok(ReissueCredentialSuccessReturn {
            credential: bundle.credential,
            transfer_witness: bundle.transfer_witness,
            commit_receipt,
        })
    }

    fn reissue_from_coin_bytes(
        &self,
        public_parameters: &C12MpPublicParameters,
        input_credential: &C12MpCredential,
        coin_bytes: &[u8],
        domain_tag: &[u8],
        transcript_context: &[u8],
    ) -> InternalReissueBundleReturn {
        let input_checked = self
            .check_credential_impl(
                CheckCredentialParams,
                CheckCredentialPayload {
                    public_parameters,
                    credential: input_credential,
                },
            )?
            .reconstructed;

        let desc = public_parameters.descriptor();
        let gad = desc.gadget_descriptor();
        let nu = gad.module_rank();
        let mu0 = gad.base_columns();
        let degree = CyclotomicDegree::Primary256;

        let coset_seed = derive_kem_subseed_wrapper(
            coin_bytes,
            b"CT-C12-MP-REISSUE-SEED-V1",
            desc,
            domain_tag,
            transcript_context,
        )?;

        let (e_rest_prime, coset_r) = match public_parameters.public_hint() {
            C12MpPublicHint::ErasedRz(bundle) => {
                let mut centers = build_erased_rz_coset_centers(input_checked.b1())?;
                let r_poly = self.sample_nonzero_coset_perturbation(
                    &coset_seed,
                    desc,
                    &centers,
                    transcript_context,
                )?;
                centers.clear();

                let tail_len = mu0.saturating_sub(nu);
                let mut new_erest = Vec::with_capacity(tail_len.saturating_add(2));
                for offset in 0..tail_len {
                    let col_idx = nu.saturating_add(offset);
                    let r_z = self
                        .ring_capability
                        .signed_negacyclic_mul(
                            SignedNegacyclicMulParams { degree },
                            SignedNegacyclicMulPayload {
                                lhs: &r_poly,
                                rhs: &bundle.z_top()[col_idx],
                            },
                        )
                        .map_err(C12MpKemError::LatticeRing)?
                        .product;
                    let updated = self
                        .ring_capability
                        .signed_add(
                            SignedAddParams { degree },
                            SignedAddPayload {
                                lhs: &input_checked.a_tail()[offset],
                                rhs: &r_z,
                            },
                        )
                        .map_err(C12MpKemError::LatticeRing)?
                        .sum;
                    new_erest.push(updated);
                }
                let two_r = self
                    .ring_capability
                    .signed_add(
                        SignedAddParams { degree },
                        SignedAddPayload {
                            lhs: &r_poly,
                            rhs: &r_poly,
                        },
                    )
                    .map_err(C12MpKemError::LatticeRing)?
                    .sum;
                let b1_prime = self
                    .ring_capability
                    .signed_add(
                        SignedAddParams { degree },
                        SignedAddPayload {
                            lhs: input_checked.b1(),
                            rhs: &two_r,
                        },
                    )
                    .map_err(C12MpKemError::LatticeRing)?
                    .sum;
                let r_m2 = self
                    .ring_capability
                    .signed_negacyclic_mul(
                        SignedNegacyclicMulParams { degree },
                        SignedNegacyclicMulPayload {
                            lhs: &r_poly,
                            rhs: bundle.m2(),
                        },
                    )
                    .map_err(C12MpKemError::LatticeRing)?
                    .product;
                let b2_prime = self
                    .ring_capability
                    .signed_add(
                        SignedAddParams { degree },
                        SignedAddPayload {
                            lhs: input_checked.b2(),
                            rhs: &r_m2,
                        },
                    )
                    .map_err(C12MpKemError::LatticeRing)?
                    .sum;
                new_erest.push(b1_prime);
                new_erest.push(b2_prime);
                (new_erest, r_poly)
            }
            C12MpPublicHint::PlantedBezout(bundle) => {
                let mu = gad.extended_columns();
                let mut d_pub: Vec<&SignedPolynomial> = Vec::with_capacity(mu);
                for d_j in bundle.d_tilde().iter().take(mu0) {
                    d_pub.push(d_j);
                }
                d_pub.push(bundle.bezout_one_plus_fg());
                d_pub.push(bundle.bezout_f());

                let inner_d_e =
                    self.eval_hermitian_r_inner_product(&d_pub, input_checked.full_e())?;
                let mut centers =
                    project_bezout_coset_centers_q30(&inner_d_e, bundle.gram_polynomial())?;
                drop(inner_d_e);

                let r_poly = self.sample_nonzero_coset_perturbation(
                    &coset_seed,
                    desc,
                    &centers,
                    transcript_context,
                )?;
                centers.clear();

                let e_rest_len = mu.saturating_sub(nu);
                let mut new_erest = Vec::with_capacity(e_rest_len);
                for (&d_col, prev_col) in d_pub
                    .iter()
                    .skip(nu)
                    .zip(input_checked.full_e().iter().skip(nu))
                    .take(e_rest_len)
                {
                    let r_d = self
                        .ring_capability
                        .signed_negacyclic_mul(
                            SignedNegacyclicMulParams { degree },
                            SignedNegacyclicMulPayload {
                                lhs: &r_poly,
                                rhs: d_col,
                            },
                        )
                        .map_err(C12MpKemError::LatticeRing)?
                        .product;
                    let updated = self
                        .ring_capability
                        .signed_add(
                            SignedAddParams { degree },
                            SignedAddPayload {
                                lhs: prev_col,
                                rhs: &r_d,
                            },
                        )
                        .map_err(C12MpKemError::LatticeRing)?
                        .sum;
                    new_erest.push(updated);
                }
                (new_erest, r_poly)
            }
        };

        let next_credential = C12MpCredential::try_new(C12MpCredentialConstructorParams {
            descriptor: desc.clone(),
            e_rest: e_rest_prime,
        })?;
        let next_checked = self
            .check_credential_impl(
                CheckCredentialParams,
                CheckCredentialPayload {
                    public_parameters,
                    credential: &next_credential,
                },
            )?
            .reconstructed;

        if !exact_z_invariants_conserved_ct(
            input_checked.evaluated_invariants(),
            next_checked.evaluated_invariants(),
        ) {
            return Err(C12MpKemError::ReissueInvariantDrift {
                hint_kind: desc.hint_kind(),
            });
        }
        drop(input_checked);
        drop(next_checked);

        let transfer_witness =
            C12MpTransferWitness::try_new(C12MpTransferWitnessConstructorParams {
                descriptor: desc.clone(),
                credential: next_credential.clone(),
                coset_perturbation_r: coset_r,
            })?;
        Ok(InternalReissueBundle {
            credential: next_credential,
            transfer_witness,
        })
    }

    pub(super) fn reissue_single_use_credential_impl(
        &self,
        params: ReissueSingleUseCredentialParams,
        payload: ReissueSingleUseCredentialPayload<'_>,
    ) -> ReissueSingleUseCredentialReturn {
        let expected_scope = payload.public_parameters.identity_scope();
        if params.identity_scope != expected_scope {
            return Err(reissue_pair_refusal(
                C12MpKemError::IdentityScopeMismatch {
                    expected_scope,
                    actual_scope: params.identity_scope,
                },
                payload.single_use_credential,
                payload.reissue_coin,
            ));
        }
        if params.purpose == C12MpReissuePurpose::HolderAssistedGrant {
            if !params.identity_scope.admits_holder_assisted_grant() {
                return Err(reissue_pair_refusal(
                    C12MpKemError::HolderAssistedGrantRefusedForScope {
                        scope: params.identity_scope,
                    },
                    payload.single_use_credential,
                    payload.reissue_coin,
                ));
            }
            if let Err(su_err) = payload.single_use_credential.admit_holder_assisted_grant() {
                return Err(reissue_pair_refusal(
                    C12MpKemError::SingleUseWrapper(su_err),
                    payload.single_use_credential,
                    payload.reissue_coin,
                ));
            }
        }
        if let Err(reason) = validate_coin_and_framing(
            &payload.reissue_coin,
            payload.domain_tag,
            payload.transcript_context,
        ) {
            return Err(reissue_pair_refusal(
                reason,
                payload.single_use_credential,
                payload.reissue_coin,
            ));
        }

        let inspected = match self.inspect_single_use_credential_e_rest_impl(
            InspectSingleUseCredentialERestParams {
                expected_descriptor: payload.public_parameters.descriptor().clone(),
            },
            InspectSingleUseCredentialERestPayload {
                single_use_wrapper: &payload.single_use_credential,
            },
        ) {
            Ok(out) => out.credential,
            Err(reason) => {
                return Err(reissue_pair_refusal(
                    reason,
                    payload.single_use_credential,
                    payload.reissue_coin,
                ));
            }
        };

        let bundle = match self.reissue_from_coin_bytes(
            payload.public_parameters,
            &inspected,
            payload.reissue_coin.expose_secret_bytes(),
            payload.domain_tag,
            payload.transcript_context,
        ) {
            Ok(b) => b,
            Err(reason) => {
                drop(inspected);
                return Err(reissue_pair_refusal(
                    reason,
                    payload.single_use_credential,
                    payload.reissue_coin,
                ));
            }
        };
        drop(inspected);

        let credential_commit_receipt =
            match payload.single_use_credential.commit(SingleUseCommitParams {
                mode: params.purpose.commit_mode(),
            }) {
                Ok(receipt) => receipt,
                Err(commit_err) => {
                    drop(bundle.credential);
                    drop(bundle.transfer_witness);
                    return Err(reissue_pair_refusal(
                        C12MpKemError::SingleUseWrapper(commit_err.reason),
                        commit_err.into_unconsumed(),
                        payload.reissue_coin,
                    ));
                }
            };

        let coin_commit_receipt = match payload.reissue_coin.commit(SingleUseCommitParams {
            mode: SingleUseCommitMode::OutputEmission,
        }) {
            Ok(receipt) => receipt,
            Err(coin_err) => {
                let unconsumed = coin_err.into_unconsumed();
                let form_descriptor = unconsumed.form_descriptor();
                drop(unconsumed);
                SingleUseCommitReceipt {
                    form_descriptor,
                    commit_mode: SingleUseCommitMode::OutputEmission,
                }
            }
        };

        Ok(ReissueSingleUseCredentialSuccessReturn {
            credential: bundle.credential,
            transfer_witness: bundle.transfer_witness,
            credential_commit_receipt,
            coin_commit_receipt,
        })
    }
}
