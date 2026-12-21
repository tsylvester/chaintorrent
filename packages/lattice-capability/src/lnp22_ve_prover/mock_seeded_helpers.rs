//! Internal `SHAKE256`-seeded compact `Lnp22VeParameterSet`, sparse planted-syndrome `C12-MP` bundle, and sparse
//! `MlweSampledWrapCoins` helpers for [`super::mock_seeded`].

#![allow(clippy::expect_used)]

use protocol_products::credential_forms::CredentialForm;
use tiny_keccak::{Hasher, Shake, Xof};

use crate::abdlop_commitment::{
    AbdlopBindingRegime, AbdlopParameterSet, AbdlopParameterSetConstructorParams,
    MIN_GARBAGE_BOOST_LAMBDA,
};
use crate::c12_mp_kem::{
    C12MpCredential, C12MpCredentialConstructorParams, C12MpKemEngine,
    C12MpKemEngineConstructorParams, C12MpMintWitness, C12MpMintWitnessFromCredentialParams,
    C12MpParameterDescriptor, C12MpParameterDescriptorConstructorParams, C12MpPresetProfile,
    C12MpPublicHint, C12MpPublicParameters, C12MpPublicParametersConstructorParams,
    C12MpTransferWitness, C12MpTransferWitnessConstructorParams, PackedC12MpPublicParameters,
};
use crate::discrete_gaussian::{
    DiscreteGaussianEngine, DiscreteGaussianEngineConstructorParams, GaussianWidth,
    GaussianWidthConstructorParams,
};
use crate::mp12_trapdoor::{
    ExpandABarPrimeParams, ExpandABarPrimePayload, IMp12TrapdoorCapability, Mp12ErasedRzHintBundle,
    Mp12ErasedRzHintBundleConstructorParams, Mp12PlantedBezoutHintBundle,
    Mp12PlantedBezoutHintBundleConstructorParams, Mp12PublicParityMatrix,
    Mp12PublicParityMatrixConstructorParams, Mp12TrapdoorEngine,
    Mp12TrapdoorEngineConstructorParams, TRAPDOOR_SEED_A_BAR_BYTE_LENGTH,
};
use crate::ntt_ring::{
    CyclotomicDegree, EmbedSignedParams, EmbedSignedPayload, ILatticeRingCapability,
    LatticeRingEngine, LatticeRingEngineConstructorParams, PrimeRingDescriptor,
    RING_DEGREE_PRIMARY, RingAddModParams, RingAddModPayload, RingMultiplyParams,
    RingMultiplyPayload, RingNegModParams, RingNegModPayload, RingPolynomial,
    RingPolynomialConstructorParams, SignedAddParams, SignedAddPayload, SignedNegacyclicMulParams,
    SignedNegacyclicMulPayload, SignedPolynomial, SignedPolynomialConstructorParams,
};

use super::interface::{
    Lnp22VeExactNormBounds, Lnp22VeExactNormBoundsConstructorParams, Lnp22VeHintInvariantKind,
    Lnp22VeParameterPreset, Lnp22VeParameterSet, Lnp22VeParameterSetConstructorParams,
};

pub(super) struct PlantedC12Bundle {
    pub(super) c12_public_parameters: C12MpPublicParameters,
    pub(super) mint_witness: C12MpMintWitness,
    pub(super) transfer_witness: C12MpTransferWitness,
}

pub(super) fn make_const_signed_poly(c0: i64, c1: i64) -> SignedPolynomial {
    let mut coeffs = vec![0_i64; RING_DEGREE_PRIMARY];
    coeffs[0] = c0;
    coeffs[1] = c1;
    SignedPolynomial::try_new(SignedPolynomialConstructorParams {
        degree: CyclotomicDegree::Primary256,
        coefficients: coeffs,
    })
    .expect("constant SignedPolynomial valid")
}

/// Builds a fast `DirectCdf`-compatible (`σ_{s1} = 8`) [`Lnp22VeParameterSet`] preserving `preset`'s exact ring,
/// `C12-MP` `(module_rank, e_rest_len)`, and `MLWE` `nu_env` dimensions.
pub(super) fn build_seeded_test_parameter_set(
    preset: Lnp22VeParameterPreset,
    use_planted_bezout: bool,
) -> Lnp22VeParameterSet {
    let base = Lnp22VeParameterSet::from_preset(preset)
        .expect("verified Lnp22VeParameterPreset builds cleanly");
    let base_ab = base.abdlop();
    let hint_kind = if use_planted_bezout {
        Lnp22VeHintInvariantKind::PlantedBezoutOrthogonal
    } else {
        Lnp22VeHintInvariantKind::ErasedRzLinear
    };
    let m1 = base
        .module_rank()
        .saturating_add(base.e_rest_len().saturating_mul(2))
        .saturating_add(base.nu_env().saturating_mul(4))
        .saturating_add(1)
        .saturating_add(hint_kind.exact_norm_claim_count());

    let c12_desc = preset
        .c12_preset_profile()
        .to_parameter_descriptor()
        .expect("verified C12MpPresetProfile builds descriptor");
    let c12_ib = c12_desc.invariant_bounds();

    let regime = base_ab.regime();
    let b_bar: u64 = 1;
    let cred_linf = match regime {
        AbdlopBindingRegime::CompressingRegimeB => c12_ib.max_credential_linf(),
        AbdlopBindingRegime::StatisticallyBindingRegimeA => b_bar,
    };
    let norm_bounds = Lnp22VeExactNormBounds::try_new(Lnp22VeExactNormBoundsConstructorParams {
        modulus: base.payload_ring().modulus(),
        max_a_head_linf: cred_linf,
        max_credential_linf: cred_linf,
        max_coset_r_linf: c12_ib.max_coset_r_linf(),
        max_a_head_l2_squared: 1,
        max_credential_l2_squared: if use_planted_bezout { 3 } else { 4 },
        max_b1_l2_squared: 1,
        max_phi1_l2_squared: 4,
        max_phi2_l2_squared: 1,
        max_w_perp_l2_squared: 15,
        max_kem_coins_l2_squared: 1,
        max_stream_noise_l2_squared: 1,
    })
    .expect("compact seeded Lnp22VeExactNormBounds valid");

    let make_width = |numerator: u64| {
        GaussianWidth::try_new(GaussianWidthConstructorParams {
            numerator,
            denominator: 1,
        })
        .expect("seeded GaussianWidth valid")
    };
    let stdev_s1 = make_width(8);
    let stdev_s2 = make_width(4_096);
    let stdev_projection = make_width(1_024);

    let make_abdlop_params =
        |rows_n: usize, cols_m2: usize, d_cut: u32, gamma: u64, b_bar_opt: Option<u64>| {
            AbdlopParameterSet::try_new(AbdlopParameterSetConstructorParams {
                regime,
                modulus_ring: base_ab.modulus_ring().clone(),
                ajtai_rows_n: rows_n,
                ajtai_cols_m1: m1,
                bdlop_rows_ell: 4,
                randomness_cols_m2: cols_m2,
                randomness_bound_nu: base_ab.randomness_bound_nu(),
                d_cut_bits: d_cut,
                gamma_cut: gamma,
                challenge_kappa: base_ab.challenge_kappa(),
                challenge_eta: base_ab.challenge_eta(),
                projection_rows: RING_DEGREE_PRIMARY,
                garbage_boost_lambda: MIN_GARBAGE_BOOST_LAMBDA,
                stat_binding_b_bar: b_bar_opt,
                stdev_s1,
                stdev_s2,
                stdev_projection,
                max_z1_l2_squared: 64_000_000,
                max_z2_l2_squared: base_ab.max_z2_l2_squared(),
                max_projection_l2_squared: 4_000_000_000,
            })
        };

    let abdlop = match regime {
        AbdlopBindingRegime::CompressingRegimeB => {
            make_abdlop_params(1, 2, base_ab.d_cut_bits(), base_ab.gamma_cut(), None)
                .expect("compact seeded Regime B AbdlopParameterSet valid")
        }
        AbdlopBindingRegime::StatisticallyBindingRegimeA => (4..=64_usize)
            .find_map(|rows_n| {
                make_abdlop_params(rows_n, rows_n.saturating_add(1), 0, 0, Some(b_bar)).ok()
            })
            .expect("compact seeded Regime A AbdlopParameterSet satisfies S38"),
    };

    Lnp22VeParameterSet::try_new(Lnp22VeParameterSetConstructorParams {
        capability_choice: base.capability_choice(),
        primary_verifier_form: base.primary_verifier_form(),
        hint_invariant_kind: hint_kind,
        payload_ring: base.payload_ring().clone(),
        abdlop,
        module_rank: base.module_rank(),
        e_rest_len: base.e_rest_len(),
        nu_env: base.nu_env(),
        norm_bounds,
        max_rejection_trials: 1,
    })
    .expect("compact seeded Lnp22VeParameterSet valid")
}

fn squeeze_rp_poly(shake: &mut Shake, ring: &PrimeRingDescriptor) -> RingPolynomial {
    let modulus = ring.modulus();
    let bits = ring.modulus_bits();
    let mask = 1_u64.wrapping_shl(bits).saturating_sub(1);
    let mut coefficients = Vec::with_capacity(RING_DEGREE_PRIMARY);
    let mut word = [0_u8; 8];
    while coefficients.len() < RING_DEGREE_PRIMARY {
        shake.squeeze(&mut word);
        let cand = u64::from_le_bytes(word) & mask;
        if cand < modulus {
            coefficients.push(cand);
        }
    }
    RingPolynomial::try_new(RingPolynomialConstructorParams {
        ring: ring.clone(),
        coefficients,
    })
    .expect("canonical < p residues construct RingPolynomial")
}

fn rp_add(
    ring_eng: &LatticeRingEngine,
    ring: &PrimeRingDescriptor,
    lhs: &RingPolynomial,
    rhs: &RingPolynomial,
) -> RingPolynomial {
    ring_eng
        .add_mod(
            RingAddModParams { ring: ring.clone() },
            RingAddModPayload { lhs, rhs },
        )
        .expect("add_mod succeeds")
        .sum
}

fn rp_neg(
    ring_eng: &LatticeRingEngine,
    ring: &PrimeRingDescriptor,
    poly: &RingPolynomial,
) -> RingPolynomial {
    ring_eng
        .neg_mod(
            RingNegModParams { ring: ring.clone() },
            RingNegModPayload { polynomial: poly },
        )
        .expect("neg_mod succeeds")
        .negated
}

fn rp_mul(
    ring_eng: &LatticeRingEngine,
    ring: &PrimeRingDescriptor,
    lhs: &RingPolynomial,
    rhs: &RingPolynomial,
) -> RingPolynomial {
    ring_eng
        .multiply_polynomials(
            RingMultiplyParams { ring: ring.clone() },
            RingMultiplyPayload { lhs, rhs },
        )
        .expect("multiply_polynomials succeeds")
        .product
}

fn rp_embed(
    ring_eng: &LatticeRingEngine,
    ring: &PrimeRingDescriptor,
    poly: &SignedPolynomial,
) -> RingPolynomial {
    ring_eng
        .embed_signed(
            EmbedSignedParams { ring: ring.clone() },
            EmbedSignedPayload { polynomial: poly },
        )
        .expect("embed_signed succeeds")
        .polynomial
}

fn eval_a0_times_signed_vec(
    ring_eng: &LatticeRingEngine,
    parity_matrix: &Mp12PublicParityMatrix,
    vec_x: &[SignedPolynomial],
) -> Vec<RingPolynomial> {
    let gad = parity_matrix.descriptor();
    let ring = gad.ring().clone();
    let nu = gad.module_rank();
    let mut x_mod = Vec::with_capacity(vec_x.len());
    let mut x_nonzero = Vec::with_capacity(vec_x.len());
    for poly in vec_x {
        x_nonzero.push(poly.coefficients().iter().any(|&c| c != 0));
        x_mod.push(rp_embed(ring_eng, &ring, poly));
    }

    let mut out = Vec::with_capacity(nu);
    for row_idx in 0..nu {
        let mut acc = x_mod[row_idx].clone();
        for (base_col, row_slice) in [
            (nu, parity_matrix.a_bar_prime_row(row_idx).unwrap_or(&[])),
            (
                nu.saturating_mul(2),
                parity_matrix.a_gadget_row(row_idx).unwrap_or(&[]),
            ),
        ] {
            for (col_offset, a_poly) in row_slice.iter().enumerate() {
                let col_idx = base_col.saturating_add(col_offset);
                if x_nonzero[col_idx] {
                    let prod = rp_mul(ring_eng, &ring, a_poly, &x_mod[col_idx]);
                    acc = rp_add(ring_eng, &ring, &acc, &prod);
                }
            }
        }
        out.push(acc);
    }
    out
}

/// Fast deterministic `SHAKE256`-seeded `C12-MP` parameter, planted syndrome `u = A · e mod p`, and mint/transfer
/// witness synthesis for any `C12MpPresetProfile` and target `CredentialForm`.
pub(super) fn synthesize_planted_c12_bundle(
    c12_profile: C12MpPresetProfile,
    credential_form: CredentialForm,
    seed: [u8; 32],
    sample_index: u64,
    use_planted_bezout: bool,
    max_credential_linf: u64,
) -> PlantedC12Bundle {
    let base_desc = c12_profile
        .to_parameter_descriptor()
        .expect("verified C12MpPresetProfile builds descriptor");
    let target_hint_kind = if use_planted_bezout {
        crate::mp12_trapdoor::Mp12HintColumnKind::PlantedBezoutHint
    } else {
        base_desc.hint_kind()
    };
    let base_ib = base_desc.invariant_bounds();
    let invariant_bounds = crate::c12_mp_kem::C12MpInvariantBounds::try_new(
        crate::c12_mp_kem::C12MpInvariantBoundsConstructorParams {
            modulus: base_desc.gadget_descriptor().ring().modulus(),
            max_a_head_linf: max_credential_linf,
            max_credential_linf,
            max_coset_r_linf: base_ib.max_coset_r_linf(),
            max_credential_l2_squared: base_ib.max_credential_l2_squared(),
            max_b1_l2_squared: base_ib.max_b1_l2_squared(),
            max_phi1_l2_squared: base_ib.max_phi1_l2_squared(),
            max_phi2_l2_squared: base_ib.max_phi2_l2_squared(),
            max_w_perp_l2_squared: base_ib.max_w_perp_l2_squared(),
        },
    )
    .expect("planted C12MpInvariantBounds valid");
    let descriptor = C12MpParameterDescriptor::try_new(C12MpParameterDescriptorConstructorParams {
        security_category: base_desc.security_category(),
        credential_form,
        gadget_descriptor: base_desc.gadget_descriptor().clone(),
        trapdoor_distribution: base_desc.trapdoor_distribution(),
        hint_kind: target_hint_kind,
        rz_distribution: base_desc.rz_distribution(),
        bezout_d_tilde_weight: base_desc.bezout_d_tilde_weight(),
        bezout_fg_weight: base_desc.bezout_fg_weight(),
        bezout_spectral_ratio_bound: base_desc.bezout_spectral_ratio_bound(),
        bezout_max_trials: base_desc.bezout_max_trials(),
        gadget_width: base_desc.gadget_width(),
        issuance_target_width: base_desc.issuance_target_width(),
        sale_width: base_desc.sale_width(),
        reissue_width: base_desc.reissue_width(),
        capsule_noise: base_desc.capsule_noise(),
        capsule_compression: *base_desc.capsule_compression(),
        invariant_bounds,
    })
    .expect("aligned C12MpParameterDescriptor builds cleanly");

    let ring_eng = LatticeRingEngine::new(LatticeRingEngineConstructorParams);
    let gauss_eng = DiscreteGaussianEngine::new(DiscreteGaussianEngineConstructorParams);
    let trap_eng = Mp12TrapdoorEngine::new(Mp12TrapdoorEngineConstructorParams {
        ring_capability: ring_eng,
        gaussian_capability: gauss_eng,
    });
    let kem_eng = C12MpKemEngine::new(C12MpKemEngineConstructorParams {
        ring_capability: ring_eng,
        gaussian_capability: gauss_eng,
        trapdoor_capability: trap_eng,
    });

    let mut shake = Shake::v256();
    shake.update(b"chaintorrent.lnp22_ve_prover.planted_c12.v1");
    shake.update(&[
        c12_profile.tag(),
        credential_form.wire_code(),
        u8::from(use_planted_bezout),
    ]);
    shake.update(&seed);
    shake.update(&sample_index.to_le_bytes());

    let mut seed_a_bar = [0_u8; TRAPDOOR_SEED_A_BAR_BYTE_LENGTH];
    shake.squeeze(&mut seed_a_bar);
    if seed_a_bar == [0_u8; TRAPDOOR_SEED_A_BAR_BYTE_LENGTH] {
        seed_a_bar[0] = 0x5A;
    }

    let gad = descriptor.gadget_descriptor();
    let ring = gad.ring().clone();
    let nu = gad.module_rank();
    let w = gad.gadget_columns();
    let mu0 = gad.base_columns();
    let mu = gad.extended_columns();

    let a_bar_prime_rows = trap_eng
        .expand_a_bar_prime(
            ExpandABarPrimeParams {
                descriptor: gad.clone(),
            },
            ExpandABarPrimePayload {
                seed_a_bar: &seed_a_bar,
                transcript_context: b"",
            },
        )
        .expect("expand_a_bar_prime succeeds")
        .a_bar_prime_rows;

    let a_gadget_rows: Vec<Vec<RingPolynomial>> = (0..nu)
        .map(|_| (0..w).map(|_| squeeze_rp_poly(&mut shake, &ring)).collect())
        .collect();
    let parity_matrix = Mp12PublicParityMatrix::try_new(Mp12PublicParityMatrixConstructorParams {
        descriptor: gad.clone(),
        seed_a_bar,
        a_bar_prime_rows,
        a_gadget_rows,
    })
    .expect("planted Mp12PublicParityMatrix valid");

    let degree = CyclotomicDegree::Primary256;
    let zero_poly = make_const_signed_poly(0, 0);
    let one_poly = make_const_signed_poly(1, 0);
    let neg_one_poly = make_const_signed_poly(-1, 0);
    let two_poly = make_const_signed_poly(2, 0);

    struct SynthesizedHintAndKernel {
        public_hint: C12MpPublicHint,
        z_kernel_vec: Vec<SignedPolynomial>,
    }
    let synthesized = if use_planted_bezout {
        let mut d_tilde = vec![zero_poly.clone(); mu0];
        d_tilde[nu] = one_poly.clone();
        let a0_d = eval_a0_times_signed_vec(&ring_eng, &parity_matrix, &d_tilde);
        let mut aux_col = Vec::with_capacity(nu);
        let mut col0 = Vec::with_capacity(nu);
        for a0_row in &a0_d {
            let aux = squeeze_rp_poly(&mut shake, &ring);
            let neg_a0 = rp_neg(&ring_eng, &ring, a0_row);
            let neg_aux = rp_neg(&ring_eng, &ring, &aux);
            col0.push(rp_add(&ring_eng, &ring, &neg_a0, &neg_aux));
            aux_col.push(aux);
        }
        let mut d_pub = d_tilde.clone();
        d_pub.extend([one_poly.clone(), one_poly.clone()]);
        let bundle =
            Mp12PlantedBezoutHintBundle::try_new(Mp12PlantedBezoutHintBundleConstructorParams {
                descriptor: gad.clone(),
                a1_columns: vec![col0, aux_col],
                d_tilde,
                bezout_one_plus_fg: one_poly.clone(),
                bezout_f: one_poly.clone(),
                gram_polynomial: make_const_signed_poly(3, 0),
            })
            .expect("planted Bezout hint bundle valid");
        SynthesizedHintAndKernel {
            public_hint: C12MpPublicHint::PlantedBezout(bundle),
            z_kernel_vec: d_pub,
        }
    } else {
        let mut rz_col0 = vec![zero_poly.clone(); mu0];
        rz_col0[nu] = one_poly.clone();
        let rz_col1 = vec![zero_poly.clone(); mu0];
        let neg_vec = |vec_p: &[RingPolynomial]| -> Vec<RingPolynomial> {
            vec_p.iter().map(|p| rp_neg(&ring_eng, &ring, p)).collect()
        };
        let a1_columns = vec![
            neg_vec(&eval_a0_times_signed_vec(
                &ring_eng,
                &parity_matrix,
                &rz_col0,
            )),
            neg_vec(&eval_a0_times_signed_vec(
                &ring_eng,
                &parity_matrix,
                &rz_col1,
            )),
        ];
        let mut z_top = vec![zero_poly.clone(); mu0];
        z_top[nu] = two_poly.clone();
        let mut z_full = z_top.clone();
        z_full.extend([two_poly, one_poly.clone()]);
        let bundle = Mp12ErasedRzHintBundle::try_new(Mp12ErasedRzHintBundleConstructorParams {
            descriptor: gad.clone(),
            a1_columns,
            z_top,
            m2: one_poly.clone(),
        })
        .expect("planted ErasedRz hint bundle valid");
        SynthesizedHintAndKernel {
            public_hint: C12MpPublicHint::ErasedRz(bundle),
            z_kernel_vec: z_full,
        }
    };
    let public_hint = synthesized.public_hint;
    let z_kernel_vec = synthesized.z_kernel_vec;

    let mut full_e = vec![zero_poly.clone(); mu];
    full_e[0] = one_poly.clone();
    if !use_planted_bezout {
        full_e[nu] = neg_one_poly.clone();
    }
    full_e[mu0] = neg_one_poly;
    full_e[mu0.saturating_add(1)] = zero_poly;

    let mut target_syndrome_u = eval_a0_times_signed_vec(&ring_eng, &parity_matrix, &full_e[..mu0]);
    for (hint_idx, a1_col) in public_hint.a1_columns().iter().enumerate() {
        let b_mod = rp_embed(&ring_eng, &ring, &full_e[mu0.saturating_add(hint_idx)]);
        for (u_row, a1_poly) in target_syndrome_u.iter_mut().zip(a1_col.iter()) {
            let prod = rp_mul(&ring_eng, &ring, a1_poly, &b_mod);
            *u_row = rp_add(&ring_eng, &ring, u_row, &prod);
        }
    }

    // Encode canonical packed bytes via a temporary C12MpPublicParameters -> pack_public_parameters round-trip.
    let placeholder_packed = PackedC12MpPublicParameters {
        matrix_a_bytes: vec![1_u8; descriptor.packed_matrix_a_byte_length()],
        target_syndrome_u_bytes: vec![1_u8; descriptor.packed_syndrome_u_byte_length()],
        public_hint_z_pub_bytes: vec![1_u8; 2_048],
    };
    let temp_pp = C12MpPublicParameters::try_new(C12MpPublicParametersConstructorParams {
        descriptor: descriptor.clone(),
        parity_matrix: parity_matrix.clone(),
        public_hint: public_hint.clone(),
        target_syndrome_u: target_syndrome_u.clone(),
        packed_components: placeholder_packed,
    })
    .expect("temp C12MpPublicParameters valid");
    let packed_components = crate::c12_mp_kem::IC12MpKemCapability::pack_public_parameters(
        &kem_eng,
        crate::c12_mp_kem::PackPublicParametersParams,
        crate::c12_mp_kem::PackPublicParametersPayload {
            public_parameters: &temp_pp,
        },
    )
    .expect("pack_public_parameters succeeds")
    .packed;
    let c12_public_parameters =
        C12MpPublicParameters::try_new(C12MpPublicParametersConstructorParams {
            descriptor: descriptor.clone(),
            parity_matrix,
            public_hint,
            target_syndrome_u,
            packed_components,
        })
        .expect("canonical C12MpPublicParameters valid");

    let mint_cred = C12MpCredential::try_new(C12MpCredentialConstructorParams {
        descriptor: descriptor.clone(),
        e_rest: full_e[nu..].to_vec(),
    })
    .expect("planted mint C12MpCredential valid");
    let mint_witness = C12MpMintWitness::from_credential(C12MpMintWitnessFromCredentialParams {
        credential: mint_cred,
    });

    let coset_r = one_poly;
    let e_rest_transfer: Vec<SignedPolynomial> = full_e[nu..]
        .iter()
        .zip(z_kernel_vec[nu..].iter())
        .map(|(e_col, z_col)| {
            let rz = ring_eng
                .signed_negacyclic_mul(
                    SignedNegacyclicMulParams { degree },
                    SignedNegacyclicMulPayload {
                        lhs: &coset_r,
                        rhs: z_col,
                    },
                )
                .expect("mul succeeds")
                .product;
            ring_eng
                .signed_add(
                    SignedAddParams { degree },
                    SignedAddPayload {
                        lhs: e_col,
                        rhs: &rz,
                    },
                )
                .expect("add succeeds")
                .sum
        })
        .collect();
    let transfer_cred = C12MpCredential::try_new(C12MpCredentialConstructorParams {
        descriptor: descriptor.clone(),
        e_rest: e_rest_transfer,
    })
    .expect("planted transfer C12MpCredential valid");
    let transfer_witness = C12MpTransferWitness::try_new(C12MpTransferWitnessConstructorParams {
        descriptor: descriptor.clone(),
        credential: transfer_cred,
        coset_perturbation_r: coset_r,
    })
    .expect("planted C12MpTransferWitness valid");

    PlantedC12Bundle {
        c12_public_parameters,
        mint_witness,
        transfer_witness,
    }
}
