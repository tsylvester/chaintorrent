//! Law verification subroutines executed by [`super::mock_conformance::run_mp12_trapdoor_conformance`].

#![allow(clippy::expect_used)]

use tiny_keccak::{Hasher, Shake, Xof};

use crate::discrete_gaussian::{BEZOUT_D_TILDE_TERNARY_WEIGHT, BEZOUT_FG_TERNARY_WEIGHT};
use crate::ntt_ring::{
    EmbedSignedParams, EmbedSignedPayload, ILatticeRingCapability, LatticeRingEngine,
    LatticeRingEngineConstructorParams, PolynomialNormsParams, PolynomialNormsPayload,
    RingAddModParams, RingAddModPayload, RingMultiplyParams, RingMultiplyPayload, RingPolynomial,
    RingPolynomialConstructorParams, RingScaleModParams, RingScaleModPayload,
    SignedConjugateParams, SignedConjugatePayload, SignedPolynomial,
    SignedPolynomialConstructorParamsOverrides, build_signed_polynomial,
};

use super::interface::{
    DEFAULT_M2_CONST_COEFF, DEFAULT_M2_X_COEFF, MAX_BEZOUT_SPECTRAL_TRIALS, Mp12GadgetDescriptor,
    Mp12HintBundleRef, Mp12PublicParityMatrix,
};
use super::interface_ops::{
    ExpandABarPrimeParams, ExpandABarPrimePayload, GenTrapParams, GenTrapPayload,
    GenerateErasedRzHintColumnsParams, GenerateErasedRzHintColumnsPayload, IMp12TrapdoorCapability,
    PlantBezoutHintColumnsParams, PlantBezoutHintColumnsPayload, SampleGParams, SampleGPayload,
    VerifyHintKernelRelationParams, VerifyHintKernelRelationPayload, VerifyTrapdoorRelationParams,
    VerifyTrapdoorRelationPayload,
};
use super::mock::{DEFAULT_MP12_DOMAIN_TAG, DEFAULT_MP12_TRANSCRIPT_CONTEXT};
use super::mock_conformance::{
    Mp12TrapdoorConformanceCheck, Mp12TrapdoorConformanceError,
    Mp12TrapdoorConformanceRegressionCase,
};
use super::mock_conformance_sampling_laws::verify_sampling_recovery_and_packing_laws;

pub(super) fn derive_case_seed_bytes(
    master_seed: &[u8; 32],
    label: &[u8],
    sample_index: u64,
) -> [u8; 32] {
    let mut shake = Shake::v256();
    shake.update(b"chaintorrent.lattice_capability.mp12_trapdoor.conformance.v1");
    shake.update(master_seed);
    shake.update(label);
    shake.update(&sample_index.to_le_bytes());
    let mut out = [0_u8; 32];
    shake.squeeze(&mut out);
    out
}

pub(super) fn eval_a0_times_signed_vec(
    ring_engine: &LatticeRingEngine,
    parity_matrix: &Mp12PublicParityMatrix,
    vec_signed: &[SignedPolynomial],
) -> Option<Vec<RingPolynomial>> {
    let descriptor = parity_matrix.descriptor();
    let ring = descriptor.ring().clone();
    let nu = descriptor.module_rank();
    let w = descriptor.gadget_columns();
    if vec_signed.len() != descriptor.base_columns() {
        return None;
    }
    let embedded: Vec<RingPolynomial> = vec_signed
        .iter()
        .map(|s| {
            ring_engine
                .embed_signed(
                    EmbedSignedParams { ring: ring.clone() },
                    EmbedSignedPayload { polynomial: s },
                )
                .ok()
                .map(|r| r.polynomial)
        })
        .collect::<Option<Vec<_>>>()?;

    let mut out = Vec::with_capacity(nu);
    for row in 0..nu {
        let mut acc = embedded[row].clone();
        let a_bar_row = parity_matrix.a_bar_prime_row(row)?;
        for col in 0..nu {
            let prod = ring_engine
                .multiply_polynomials(
                    RingMultiplyParams { ring: ring.clone() },
                    RingMultiplyPayload {
                        lhs: &a_bar_row[col],
                        rhs: &embedded[nu.saturating_add(col)],
                    },
                )
                .ok()?
                .product;
            acc = ring_engine
                .add_mod(
                    RingAddModParams { ring: ring.clone() },
                    RingAddModPayload {
                        lhs: &acc,
                        rhs: &prod,
                    },
                )
                .ok()?
                .sum;
        }
        let a_gad_row = parity_matrix.a_gadget_row(row)?;
        for col in 0..w {
            let prod = ring_engine
                .multiply_polynomials(
                    RingMultiplyParams { ring: ring.clone() },
                    RingMultiplyPayload {
                        lhs: &a_gad_row[col],
                        rhs: &embedded[descriptor.semi_random_columns().saturating_add(col)],
                    },
                )
                .ok()?
                .product;
            acc = ring_engine
                .add_mod(
                    RingAddModParams { ring: ring.clone() },
                    RingAddModPayload {
                        lhs: &acc,
                        rhs: &prod,
                    },
                )
                .ok()?
                .sum;
        }
        out.push(acc);
    }
    Some(out)
}

pub(super) fn eval_gadget_times_signed_vec(
    ring_engine: &LatticeRingEngine,
    descriptor: &Mp12GadgetDescriptor,
    gadget_preimage: &[SignedPolynomial],
) -> Option<Vec<RingPolynomial>> {
    let nu = descriptor.module_rank();
    let tau = descriptor.gadget_digits();
    let ring = descriptor.ring().clone();
    let d = ring.degree().degree();
    if gadget_preimage.len() != descriptor.gadget_columns() {
        return None;
    }
    let zero_poly = RingPolynomial::try_new(RingPolynomialConstructorParams {
        ring: ring.clone(),
        coefficients: vec![0_u64; d],
    })
    .ok()?;
    let mut out = Vec::with_capacity(nu);
    for row in 0..nu {
        let mut acc = zero_poly.clone();
        for (digit_idx, &power) in descriptor.gadget_powers().iter().enumerate().take(tau) {
            let col = row.saturating_mul(tau).saturating_add(digit_idx);
            let embedded = ring_engine
                .embed_signed(
                    EmbedSignedParams { ring: ring.clone() },
                    EmbedSignedPayload {
                        polynomial: &gadget_preimage[col],
                    },
                )
                .ok()?
                .polynomial;
            let scaled = ring_engine
                .scale_mod(
                    RingScaleModParams {
                        ring: ring.clone(),
                        scalar: power,
                    },
                    RingScaleModPayload {
                        polynomial: &embedded,
                    },
                )
                .ok()?
                .scaled;
            acc = ring_engine
                .add_mod(
                    RingAddModParams { ring: ring.clone() },
                    RingAddModPayload {
                        lhs: &acc,
                        rhs: &scaled,
                    },
                )
                .ok()?
                .sum;
        }
        out.push(acc);
    }
    Some(out)
}

pub(super) fn eval_extended_times_signed_vec(
    ring_engine: &LatticeRingEngine,
    parity_matrix: &Mp12PublicParityMatrix,
    a1_columns: &[Vec<RingPolynomial>],
    extended: &[SignedPolynomial],
) -> Option<Vec<RingPolynomial>> {
    let descriptor = parity_matrix.descriptor();
    let ring = descriptor.ring().clone();
    let nu = descriptor.module_rank();
    let mu0 = descriptor.base_columns();
    if extended.len() != descriptor.extended_columns() || a1_columns.len() != 2 {
        return None;
    }
    let mut base = eval_a0_times_signed_vec(ring_engine, parity_matrix, &extended[..mu0])?;
    for (hint_col, a1_col) in a1_columns.iter().enumerate() {
        let emb = ring_engine
            .embed_signed(
                EmbedSignedParams { ring: ring.clone() },
                EmbedSignedPayload {
                    polynomial: &extended[mu0.saturating_add(hint_col)],
                },
            )
            .ok()?
            .polynomial;
        for row in 0..nu {
            let prod = ring_engine
                .multiply_polynomials(
                    RingMultiplyParams { ring: ring.clone() },
                    RingMultiplyPayload {
                        lhs: &a1_col[row],
                        rhs: &emb,
                    },
                )
                .ok()?
                .product;
            base[row] = ring_engine
                .add_mod(
                    RingAddModParams { ring: ring.clone() },
                    RingAddModPayload {
                        lhs: &base[row],
                        rhs: &prod,
                    },
                )
                .ok()?
                .sum;
        }
    }
    Some(base)
}

pub(super) fn law_err(
    check: Mp12TrapdoorConformanceCheck,
    descriptor: &Mp12GadgetDescriptor,
    sample_index: u64,
) -> Mp12TrapdoorConformanceError {
    Mp12TrapdoorConformanceError::LawViolated {
        check,
        degree: descriptor.degree(),
        modulus: descriptor.ring().modulus(),
        module_rank: descriptor.module_rank(),
        gadget_base: descriptor.gadget_base(),
        sample_index,
    }
}

pub(super) fn op_err(
    check: Mp12TrapdoorConformanceCheck,
    descriptor: &Mp12GadgetDescriptor,
    sample_index: u64,
    error: super::interface::Mp12TrapdoorError,
) -> Mp12TrapdoorConformanceError {
    Mp12TrapdoorConformanceError::OperationFailed {
        check,
        degree: descriptor.degree(),
        modulus: descriptor.ring().modulus(),
        module_rank: descriptor.module_rank(),
        gadget_base: descriptor.gadget_base(),
        sample_index,
        error,
    }
}

pub(super) fn refusal_err(
    check: Mp12TrapdoorConformanceCheck,
    descriptor: &Mp12GadgetDescriptor,
    sample_index: u64,
    actual_error: Option<super::interface::Mp12TrapdoorError>,
) -> Mp12TrapdoorConformanceError {
    Mp12TrapdoorConformanceError::RefusalContractBroken {
        check,
        degree: descriptor.degree(),
        modulus: descriptor.ring().modulus(),
        module_rank: descriptor.module_rank(),
        gadget_base: descriptor.gadget_base(),
        sample_index,
        actual_error,
    }
}

pub(super) fn verify_all_mp12_laws_for_case<C: IMp12TrapdoorCapability>(
    capability: &C,
    case: &Mp12TrapdoorConformanceRegressionCase,
    master_seed: &[u8; 32],
    sample_index: u64,
) -> Result<usize, Mp12TrapdoorConformanceError> {
    let descriptor = &case.descriptor;
    let distribution = case.distribution;
    let gadget_width = case.gadget_width;
    let seed = &case.seed;
    let syndrome = case.syndrome.as_slice();
    let ring_engine = LatticeRingEngine::new(LatticeRingEngineConstructorParams);

    // Law 1: DeterministicABarExpansionAndGenTrapIdentity
    let check1 = Mp12TrapdoorConformanceCheck::DeterministicABarExpansionAndGenTrapIdentity;
    let gen1 = capability
        .gen_trap(
            GenTrapParams {
                descriptor: descriptor.clone(),
                distribution,
            },
            GenTrapPayload {
                seed,
                domain_tag: DEFAULT_MP12_DOMAIN_TAG,
                transcript_context: DEFAULT_MP12_TRANSCRIPT_CONTEXT,
            },
        )
        .map_err(|e| op_err(check1, descriptor, sample_index, e))?;
    let gen2 = capability
        .gen_trap(
            GenTrapParams {
                descriptor: descriptor.clone(),
                distribution,
            },
            GenTrapPayload {
                seed,
                domain_tag: DEFAULT_MP12_DOMAIN_TAG,
                transcript_context: DEFAULT_MP12_TRANSCRIPT_CONTEXT,
            },
        )
        .map_err(|e| op_err(check1, descriptor, sample_index, e))?;
    let gen_other_tag = capability
        .gen_trap(
            GenTrapParams {
                descriptor: descriptor.clone(),
                distribution,
            },
            GenTrapPayload {
                seed,
                domain_tag: b"chaintorrent.mp12.alt-domain",
                transcript_context: DEFAULT_MP12_TRANSCRIPT_CONTEXT,
            },
        )
        .map_err(|e| op_err(check1, descriptor, sample_index, e))?;
    let expanded_abar = capability
        .expand_a_bar_prime(
            ExpandABarPrimeParams {
                descriptor: descriptor.clone(),
            },
            ExpandABarPrimePayload {
                seed_a_bar: gen1.parity_matrix.seed_a_bar(),
                transcript_context: DEFAULT_MP12_TRANSCRIPT_CONTEXT,
            },
        )
        .map_err(|e| op_err(check1, descriptor, sample_index, e))?;
    let verified_trap = capability
        .verify_trapdoor_relation(
            VerifyTrapdoorRelationParams,
            VerifyTrapdoorRelationPayload {
                parity_matrix: &gen1.parity_matrix,
                trapdoor: &gen1.trapdoor,
                transcript_context: DEFAULT_MP12_TRANSCRIPT_CONTEXT,
            },
        )
        .map_err(|e| op_err(check1, descriptor, sample_index, e))?;
    if gen1.parity_matrix != gen2.parity_matrix
        || gen1.trapdoor != gen2.trapdoor
        || gen1.parity_matrix == gen_other_tag.parity_matrix
        || expanded_abar.a_bar_prime_rows.as_slice() != gen1.parity_matrix.a_bar_prime_rows()
        || verified_trap.verified_columns != descriptor.gadget_columns()
    {
        return Err(law_err(check1, descriptor, sample_index));
    }

    // Law 2: ErasedRzHintKernelIdentityAndZeroization
    let check2 = Mp12TrapdoorConformanceCheck::ErasedRzHintKernelIdentityAndZeroization;
    let mut m2_coeffs = vec![0_i64; descriptor.degree().degree()];
    m2_coeffs[0] = DEFAULT_M2_CONST_COEFF;
    m2_coeffs[1] = DEFAULT_M2_X_COEFF;
    let m2 = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(descriptor.degree()),
        coefficients: Some(m2_coeffs),
    });
    let erased = capability
        .generate_erased_rz_hint_columns(
            GenerateErasedRzHintColumnsParams {
                rz_distribution: distribution,
            },
            GenerateErasedRzHintColumnsPayload {
                parity_matrix: &gen1.parity_matrix,
                m2: &m2,
                rz_seed: seed,
                domain_tag: DEFAULT_MP12_DOMAIN_TAG,
                transcript_context: DEFAULT_MP12_TRANSCRIPT_CONTEXT,
            },
        )
        .map_err(|e| op_err(check2, descriptor, sample_index, e))?
        .hint_bundle;
    let verified_erased = capability
        .verify_hint_kernel_relation(
            VerifyHintKernelRelationParams,
            VerifyHintKernelRelationPayload {
                parity_matrix: &gen1.parity_matrix,
                hint_bundle: Mp12HintBundleRef::ErasedRz(&erased),
            },
        )
        .map_err(|e| op_err(check2, descriptor, sample_index, e))?;
    if verified_erased.verified_rows != descriptor.module_rank()
        || erased.z_top().len() != descriptor.base_columns()
    {
        return Err(law_err(check2, descriptor, sample_index));
    }

    // Law 3: PlantedBezoutHintKernelAndSpectralPositivity
    let check3 = Mp12TrapdoorConformanceCheck::PlantedBezoutHintKernelAndSpectralPositivity;
    let bezout = capability
        .plant_bezout_hint_columns(
            PlantBezoutHintColumnsParams {
                d_tilde_ternary_weight: BEZOUT_D_TILDE_TERNARY_WEIGHT,
                fg_ternary_weight: BEZOUT_FG_TERNARY_WEIGHT,
                spectral_ratio_bound: None,
                max_trials: MAX_BEZOUT_SPECTRAL_TRIALS,
            },
            PlantBezoutHintColumnsPayload {
                parity_matrix: &gen1.parity_matrix,
                seed,
                domain_tag: DEFAULT_MP12_DOMAIN_TAG,
                transcript_context: DEFAULT_MP12_TRANSCRIPT_CONTEXT,
            },
        )
        .map_err(|e| op_err(check3, descriptor, sample_index, e))?;
    let verified_bezout = capability
        .verify_hint_kernel_relation(
            VerifyHintKernelRelationParams,
            VerifyHintKernelRelationPayload {
                parity_matrix: &gen1.parity_matrix,
                hint_bundle: Mp12HintBundleRef::PlantedBezout(&bezout.hint_bundle),
            },
        )
        .map_err(|e| op_err(check3, descriptor, sample_index, e))?;
    let conj_gram = ring_engine
        .signed_conjugate(
            SignedConjugateParams {
                degree: descriptor.degree(),
            },
            SignedConjugatePayload {
                polynomial: bezout.hint_bundle.gram_polynomial(),
            },
        )
        .expect("signed_conjugate succeeds")
        .conjugated;
    if verified_bezout.verified_rows != descriptor.module_rank()
        || bezout.trials_used == 0
        || conj_gram != *bezout.hint_bundle.gram_polynomial()
        || bezout.hint_bundle.gram_polynomial().coefficients()[0] <= 0
    {
        return Err(law_err(check3, descriptor, sample_index));
    }

    // Law 4: SampleGPreimageIdentityAndGaussianNormBounds
    let check4 = Mp12TrapdoorConformanceCheck::SampleGPreimageIdentityAndGaussianNormBounds;
    let sampled_g = capability
        .sample_g(
            SampleGParams {
                descriptor: descriptor.clone(),
                gadget_width,
            },
            SampleGPayload {
                syndrome,
                seed,
                domain_tag: DEFAULT_MP12_DOMAIN_TAG,
                transcript_context: DEFAULT_MP12_TRANSCRIPT_CONTEXT,
            },
        )
        .map_err(|e| op_err(check4, descriptor, sample_index, e))?
        .gadget_preimage;
    let reconstructed_g = eval_gadget_times_signed_vec(&ring_engine, descriptor, &sampled_g);
    let max_g_bound = gadget_width
        .tailcut_abs_bound()
        .saturating_mul(descriptor.gadget_base().saturating_add(2));
    let g_norms_ok = sampled_g.iter().all(|poly| {
        ring_engine
            .polynomial_norms(
                PolynomialNormsParams {
                    degree: descriptor.degree(),
                },
                PolynomialNormsPayload { polynomial: poly },
            )
            .is_ok_and(|n| n.linf_norm <= max_g_bound)
    });
    if reconstructed_g.as_deref() != Some(syndrome) || !g_norms_ok {
        return Err(law_err(check4, descriptor, sample_index));
    }

    verify_sampling_recovery_and_packing_laws(
        capability,
        case,
        &gen1,
        &bezout.hint_bundle,
        master_seed,
        sample_index,
    )?;

    Ok(7)
}
