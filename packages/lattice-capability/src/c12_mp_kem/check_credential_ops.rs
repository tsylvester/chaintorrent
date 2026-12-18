//! `I_ν` `a_head` reconstruction, exact `∞`-hop integer `Z`-invariant evaluation (`Φ_1, Φ_2` and `w_⊥`), and
//! `check_credential` implementations for [`super::C12MpKemEngine`].

use crate::discrete_gaussian::IDiscreteGaussianCapability;
use crate::mp12_trapdoor::{IMp12TrapdoorCapability, Mp12PublicParityMatrix};
use crate::ntt_ring::{
    CenterLiftParams, CenterLiftPayload, CyclotomicDegree, EmbedSignedParams, EmbedSignedPayload,
    ILatticeRingCapability, NttForwardParams, NttForwardPayload, NttInnerProductParams,
    NttInnerProductPayload, NttInverseParams, NttInversePayload, NttPolynomial,
    PolynomialNormsParams, PolynomialNormsPayload, RING_DEGREE_PRIMARY, RingAddModParams,
    RingAddModPayload, RingPolynomial, RingSubModParams, RingSubModPayload, SignedAddParams,
    SignedAddPayload, SignedConjugateParams, SignedConjugatePayload, SignedNegacyclicMulParams,
    SignedNegacyclicMulPayload, SignedPolynomial, SignedPolynomialConstructorParams,
    SignedSubParams, SignedSubPayload, VectorNormsParams, VectorNormsPayload,
};

use super::interface::{
    C12MpCredential, C12MpEvaluatedInvariants, C12MpKemError, C12MpPublicHint,
    C12MpReconstructedCredential, C12MpReconstructedCredentialConstructorParams,
    InternalInvariantsReturn, InternalRingPolysReturn, InternalSignedPolyReturn,
};
use super::interface_ops::{
    C12MpKemEngine, CheckCredentialParams, CheckCredentialPayload, CheckCredentialReturn,
    CheckCredentialSuccessReturn, ReconstructAHeadParams, ReconstructAHeadPayload,
    ReconstructAHeadReturn, ReconstructAHeadSuccessReturn,
};

impl<R, G, T> C12MpKemEngine<R, G, T>
where
    R: ILatticeRingCapability,
    G: IDiscreteGaussianCapability,
    T: IMp12TrapdoorCapability,
{
    fn eval_a_rest_times_e_rest_ntt(
        &self,
        parity_matrix: &Mp12PublicParityMatrix,
        a1_columns: &[Vec<RingPolynomial>],
        credential: &C12MpCredential,
    ) -> InternalRingPolysReturn {
        let gad = parity_matrix.descriptor();
        let ring = gad.ring().clone();
        let nu = gad.module_rank();
        let rest_len = credential.e_rest().len();

        let mut e_rest_ntt: Vec<NttPolynomial> = Vec::with_capacity(rest_len);
        for poly in credential.e_rest() {
            let emb = self
                .ring_capability
                .embed_signed(
                    EmbedSignedParams { ring: ring.clone() },
                    EmbedSignedPayload { polynomial: poly },
                )
                .map_err(C12MpKemError::LatticeRing)?
                .polynomial;
            let ntt = self
                .ring_capability
                .ntt_forward(
                    NttForwardParams { ring: ring.clone() },
                    NttForwardPayload { polynomial: &emb },
                )
                .map_err(C12MpKemError::LatticeRing)?
                .ntt_polynomial;
            e_rest_ntt.push(ntt);
        }

        let mut out = Vec::with_capacity(nu);
        for row_idx in 0..nu {
            let abar_row = parity_matrix.a_bar_prime_row(row_idx).unwrap_or(&[]);
            let agad_row = parity_matrix.a_gadget_row(row_idx).unwrap_or(&[]);
            let mut row_ntt: Vec<NttPolynomial> = Vec::with_capacity(rest_len);
            for entry in abar_row.iter().chain(agad_row.iter()) {
                let ntt = self
                    .ring_capability
                    .ntt_forward(
                        NttForwardParams { ring: ring.clone() },
                        NttForwardPayload { polynomial: entry },
                    )
                    .map_err(C12MpKemError::LatticeRing)?
                    .ntt_polynomial;
                row_ntt.push(ntt);
            }
            for col in a1_columns {
                if let Some(entry) = col.get(row_idx) {
                    let ntt = self
                        .ring_capability
                        .ntt_forward(
                            NttForwardParams { ring: ring.clone() },
                            NttForwardPayload { polynomial: entry },
                        )
                        .map_err(C12MpKemError::LatticeRing)?
                        .ntt_polynomial;
                    row_ntt.push(ntt);
                }
            }
            let ip_ntt = self
                .ring_capability
                .ntt_inner_product(
                    NttInnerProductParams { ring: ring.clone() },
                    NttInnerProductPayload {
                        lhs: &row_ntt,
                        rhs: &e_rest_ntt,
                    },
                )
                .map_err(C12MpKemError::LatticeRing)?
                .inner_product;
            let row_prod = self
                .ring_capability
                .ntt_inverse(
                    NttInverseParams { ring: ring.clone() },
                    NttInversePayload {
                        ntt_polynomial: &ip_ntt,
                    },
                )
                .map_err(C12MpKemError::LatticeRing)?
                .polynomial;
            out.push(row_prod);
        }
        Ok(out)
    }

    pub(super) fn evaluate_exact_invariants(
        &self,
        public_hint: &C12MpPublicHint,
        full_e: &[SignedPolynomial],
    ) -> InternalInvariantsReturn {
        let degree = CyclotomicDegree::Primary256;
        match public_hint {
            C12MpPublicHint::ErasedRz(bundle) => {
                let mu0 = bundle.descriptor().base_columns();
                let b1 = &full_e[mu0];
                let b2 = &full_e[mu0.saturating_add(1)];
                let mut phi1 = Vec::with_capacity(mu0);
                for (j, z_top_j) in bundle.z_top().iter().enumerate().take(mu0) {
                    let a_j = &full_e[j];
                    let two_a = self
                        .ring_capability
                        .signed_add(
                            SignedAddParams { degree },
                            SignedAddPayload { lhs: a_j, rhs: a_j },
                        )
                        .map_err(C12MpKemError::LatticeRing)?
                        .sum;
                    let z_mul_b1 = self
                        .ring_capability
                        .signed_negacyclic_mul(
                            SignedNegacyclicMulParams { degree },
                            SignedNegacyclicMulPayload {
                                lhs: z_top_j,
                                rhs: b1,
                            },
                        )
                        .map_err(C12MpKemError::LatticeRing)?
                        .product;
                    let diff = self
                        .ring_capability
                        .signed_sub(
                            SignedSubParams { degree },
                            SignedSubPayload {
                                lhs: &two_a,
                                rhs: &z_mul_b1,
                            },
                        )
                        .map_err(C12MpKemError::LatticeRing)?
                        .difference;
                    phi1.push(diff);
                }
                let m2_b1 = self
                    .ring_capability
                    .signed_negacyclic_mul(
                        SignedNegacyclicMulParams { degree },
                        SignedNegacyclicMulPayload {
                            lhs: bundle.m2(),
                            rhs: b1,
                        },
                    )
                    .map_err(C12MpKemError::LatticeRing)?
                    .product;
                let two_b2 = self
                    .ring_capability
                    .signed_add(
                        SignedAddParams { degree },
                        SignedAddPayload { lhs: b2, rhs: b2 },
                    )
                    .map_err(C12MpKemError::LatticeRing)?
                    .sum;
                let phi2 = self
                    .ring_capability
                    .signed_sub(
                        SignedSubParams { degree },
                        SignedSubPayload {
                            lhs: &m2_b1,
                            rhs: &two_b2,
                        },
                    )
                    .map_err(C12MpKemError::LatticeRing)?
                    .difference;

                let b1_l2_squared = self
                    .ring_capability
                    .polynomial_norms(
                        PolynomialNormsParams { degree },
                        PolynomialNormsPayload { polynomial: b1 },
                    )
                    .map_err(C12MpKemError::LatticeRing)?
                    .l2_norm_squared;
                let phi1_l2_squared = self
                    .ring_capability
                    .vector_norms(
                        VectorNormsParams { degree },
                        VectorNormsPayload { polynomials: &phi1 },
                    )
                    .map_err(C12MpKemError::LatticeRing)?
                    .l2_norm_squared;
                let phi2_l2_squared = self
                    .ring_capability
                    .polynomial_norms(
                        PolynomialNormsParams { degree },
                        PolynomialNormsPayload { polynomial: &phi2 },
                    )
                    .map_err(C12MpKemError::LatticeRing)?
                    .l2_norm_squared;

                Ok(C12MpEvaluatedInvariants::ErasedRz {
                    phi1,
                    phi2,
                    b1_l2_squared,
                    phi1_l2_squared,
                    phi2_l2_squared,
                })
            }
            C12MpPublicHint::PlantedBezout(bundle) => {
                let mu0 = bundle.descriptor().base_columns();
                let mu = bundle.descriptor().extended_columns();
                let mut d_pub: Vec<&SignedPolynomial> = Vec::with_capacity(mu);
                for d_j in bundle.d_tilde().iter().take(mu0) {
                    d_pub.push(d_j);
                }
                d_pub.push(bundle.bezout_one_plus_fg());
                d_pub.push(bundle.bezout_f());

                let inner_d_e = self.eval_hermitian_r_inner_product(&d_pub, full_e)?;
                let g_d = bundle.gram_polynomial();
                let mut w_perp = Vec::with_capacity(mu);
                for (j, d_j) in d_pub.iter().enumerate().take(mu) {
                    let gd_ej = self
                        .ring_capability
                        .signed_negacyclic_mul(
                            SignedNegacyclicMulParams { degree },
                            SignedNegacyclicMulPayload {
                                lhs: g_d,
                                rhs: &full_e[j],
                            },
                        )
                        .map_err(C12MpKemError::LatticeRing)?
                        .product;
                    let dj_ip = self
                        .ring_capability
                        .signed_negacyclic_mul(
                            SignedNegacyclicMulParams { degree },
                            SignedNegacyclicMulPayload {
                                lhs: d_j,
                                rhs: &inner_d_e,
                            },
                        )
                        .map_err(C12MpKemError::LatticeRing)?
                        .product;
                    let diff = self
                        .ring_capability
                        .signed_sub(
                            SignedSubParams { degree },
                            SignedSubPayload {
                                lhs: &gd_ej,
                                rhs: &dj_ip,
                            },
                        )
                        .map_err(C12MpKemError::LatticeRing)?
                        .difference;
                    w_perp.push(diff);
                }
                let w_perp_l2_squared = self
                    .ring_capability
                    .vector_norms(
                        VectorNormsParams { degree },
                        VectorNormsPayload {
                            polynomials: &w_perp,
                        },
                    )
                    .map_err(C12MpKemError::LatticeRing)?
                    .l2_norm_squared;

                Ok(C12MpEvaluatedInvariants::PlantedBezout {
                    w_perp,
                    w_perp_l2_squared,
                })
            }
        }
    }

    pub(super) fn eval_hermitian_r_inner_product(
        &self,
        d_pub: &[&SignedPolynomial],
        full_e: &[SignedPolynomial],
    ) -> InternalSignedPolyReturn {
        let degree = CyclotomicDegree::Primary256;
        let mut acc = SignedPolynomial::try_new(SignedPolynomialConstructorParams {
            degree,
            coefficients: vec![0_i64; RING_DEGREE_PRIMARY],
        })
        .map_err(C12MpKemError::LatticeRing)?;
        for (d_j, e_j) in d_pub.iter().zip(full_e.iter()) {
            let conj_dj = self
                .ring_capability
                .signed_conjugate(
                    SignedConjugateParams { degree },
                    SignedConjugatePayload { polynomial: d_j },
                )
                .map_err(C12MpKemError::LatticeRing)?
                .conjugated;
            let prod = self
                .ring_capability
                .signed_negacyclic_mul(
                    SignedNegacyclicMulParams { degree },
                    SignedNegacyclicMulPayload {
                        lhs: &conj_dj,
                        rhs: e_j,
                    },
                )
                .map_err(C12MpKemError::LatticeRing)?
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
                .map_err(C12MpKemError::LatticeRing)?
                .sum;
        }
        Ok(acc)
    }

    pub(super) fn reconstruct_a_head_impl(
        &self,
        _params: ReconstructAHeadParams,
        payload: ReconstructAHeadPayload<'_>,
    ) -> ReconstructAHeadReturn {
        if payload.public_parameters.descriptor() != payload.credential.descriptor() {
            return Err(C12MpKemError::ParameterDescriptorMismatch);
        }
        let desc = payload.public_parameters.descriptor();
        let gad = desc.gadget_descriptor();
        let ring = gad.ring().clone();
        let nu = gad.module_rank();
        let mu = gad.extended_columns();

        let a_rest_e_rest = self.eval_a_rest_times_e_rest_ntt(
            payload.public_parameters.parity_matrix(),
            payload.public_parameters.public_hint().a1_columns(),
            payload.credential,
        )?;
        let u_slice = payload.public_parameters.target_syndrome_u();
        let mut a_head = Vec::with_capacity(nu);
        for row_idx in 0..nu {
            let diff_mod = self
                .ring_capability
                .sub_mod(
                    RingSubModParams { ring: ring.clone() },
                    RingSubModPayload {
                        lhs: &u_slice[row_idx],
                        rhs: &a_rest_e_rest[row_idx],
                    },
                )
                .map_err(C12MpKemError::LatticeRing)?
                .difference;
            let centered = self
                .ring_capability
                .center_lift(
                    CenterLiftParams { ring: ring.clone() },
                    CenterLiftPayload {
                        polynomial: &diff_mod,
                    },
                )
                .map_err(C12MpKemError::LatticeRing)?
                .centered;
            a_head.push(centered);
        }

        let a_head_norms = self
            .ring_capability
            .vector_norms(
                VectorNormsParams {
                    degree: CyclotomicDegree::Primary256,
                },
                VectorNormsPayload {
                    polynomials: &a_head,
                },
            )
            .map_err(C12MpKemError::LatticeRing)?;
        let max_a_head_linf = desc.invariant_bounds().max_a_head_linf();
        if a_head_norms.linf_norm > max_a_head_linf {
            return Err(C12MpKemError::AHeadInfinityBoundExceeded { max_a_head_linf });
        }

        let mut full_e = Vec::with_capacity(mu);
        full_e.extend(a_head);
        full_e.extend_from_slice(payload.credential.e_rest());

        let full_norms = self
            .ring_capability
            .vector_norms(
                VectorNormsParams {
                    degree: CyclotomicDegree::Primary256,
                },
                VectorNormsPayload {
                    polynomials: &full_e,
                },
            )
            .map_err(C12MpKemError::LatticeRing)?;
        let evaluated_invariants =
            self.evaluate_exact_invariants(payload.public_parameters.public_hint(), &full_e)?;

        let reconstructed =
            C12MpReconstructedCredential::try_new(C12MpReconstructedCredentialConstructorParams {
                descriptor: desc.clone(),
                full_e,
                evaluated_invariants,
                a_head_linf: a_head_norms.linf_norm,
                credential_linf: full_norms.linf_norm,
                credential_l2_squared: full_norms.l2_norm_squared,
            })?;
        Ok(ReconstructAHeadSuccessReturn { reconstructed })
    }

    pub(super) fn check_credential_impl(
        &self,
        _params: CheckCredentialParams,
        payload: CheckCredentialPayload<'_>,
    ) -> CheckCredentialReturn {
        let reconstructed = self
            .reconstruct_a_head_impl(
                ReconstructAHeadParams,
                ReconstructAHeadPayload {
                    public_parameters: payload.public_parameters,
                    credential: payload.credential,
                },
            )?
            .reconstructed;

        let desc = payload.public_parameters.descriptor();
        let gad = desc.gadget_descriptor();
        let ring = gad.ring().clone();
        let nu = gad.module_rank();
        let a_rest_e_rest = self.eval_a_rest_times_e_rest_ntt(
            payload.public_parameters.parity_matrix(),
            payload.public_parameters.public_hint().a1_columns(),
            payload.credential,
        )?;
        let u_slice = payload.public_parameters.target_syndrome_u();
        for row_idx in 0..nu {
            let head_emb = self
                .ring_capability
                .embed_signed(
                    EmbedSignedParams { ring: ring.clone() },
                    EmbedSignedPayload {
                        polynomial: &reconstructed.a_head()[row_idx],
                    },
                )
                .map_err(C12MpKemError::LatticeRing)?
                .polynomial;
            let lhs = self
                .ring_capability
                .add_mod(
                    RingAddModParams { ring: ring.clone() },
                    RingAddModPayload {
                        lhs: &head_emb,
                        rhs: &a_rest_e_rest[row_idx],
                    },
                )
                .map_err(C12MpKemError::LatticeRing)?
                .sum;
            if lhs != u_slice[row_idx] {
                return Err(C12MpKemError::CredentialSyndromeMismatch { row_index: row_idx });
            }
        }

        let inv_bounds = desc.invariant_bounds();
        if reconstructed.credential_linf() > inv_bounds.max_credential_linf()
            || reconstructed.credential_l2_squared() > inv_bounds.max_credential_l2_squared()
        {
            return Err(C12MpKemError::CredentialNormBoundExceeded {
                max_linf: inv_bounds.max_credential_linf(),
                max_l2_squared: inv_bounds.max_credential_l2_squared(),
            });
        }

        match reconstructed.evaluated_invariants() {
            C12MpEvaluatedInvariants::ErasedRz {
                b1_l2_squared,
                phi1_l2_squared,
                phi2_l2_squared,
                ..
            } => {
                if *b1_l2_squared > inv_bounds.max_b1_l2_squared()
                    || *phi1_l2_squared > inv_bounds.max_phi1_l2_squared()
                    || *phi2_l2_squared > inv_bounds.max_phi2_l2_squared()
                {
                    return Err(C12MpKemError::InvariantNormBoundExceeded {
                        hint_kind: desc.hint_kind(),
                    });
                }
            }
            C12MpEvaluatedInvariants::PlantedBezout {
                w_perp_l2_squared, ..
            } => {
                if *w_perp_l2_squared > inv_bounds.max_w_perp_l2_squared() {
                    return Err(C12MpKemError::InvariantNormBoundExceeded {
                        hint_kind: desc.hint_kind(),
                    });
                }
            }
        }

        Ok(CheckCredentialSuccessReturn { reconstructed })
    }
}
