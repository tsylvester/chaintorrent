//! Unit tests proving [`super::AbdlopCommitmentEngine`] uncompressed and `Decompose_q` masked rounds and pure-integer
//! constant-time rejection sampling (`StandardRej1`, `OneTimeSignRej2`, `BimodalRej0`).

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};

use crate::discrete_gaussian::{
    DiscreteGaussianEngineConstructorParamsOverrides, GaussianWidthConstructorParamsOverrides,
    MAX_SAMPLER_SEED_BYTE_LENGTH, MIN_SAMPLER_SEED_BYTE_LENGTH, build_discrete_gaussian_engine,
    build_gaussian_width,
};
use crate::ntt_ring::{
    CyclotomicDegree, E77_SET1_Q, LatticeRingEngineConstructorParamsOverrides,
    PrimeRingDescriptorConstructorParamsOverrides, SignedPolynomialConstructorParamsOverrides,
    build_lattice_ring_engine, build_prime_ring_descriptor, build_signed_polynomial,
};

use super::interface::{
    AbdlopBindingRegime, AbdlopCommitmentError, AbdlopModulusRingSource, RejectionSamplingMode,
};
use super::interface_gadget_fs::IAbdlopCommitmentCapability;
use super::mock::{
    AbdlopCommitmentEngineConstructorParamsOverrides, AbdlopModulusRingConstructorParamsOverrides,
    AbdlopParameterSetConstructorParamsOverrides, AbdlopPublicMatrixOverrides,
    DEFAULT_ABDLOP_DOMAIN_TAG, DEFAULT_ABDLOP_TEST_SEED, SeededAbdlopWitnessParamsOverrides,
    build_abdlop_commitment_engine, build_abdlop_modulus_ring, build_abdlop_parameter_set,
    build_abdlop_public_matrix, build_seeded_abdlop_witness_params,
    build_seeded_abdlop_witness_vector,
};
use super::mock_ops::{
    ComputeMaskedRoundParamsOverrides, ComputeMaskedRoundPayloadOverrides,
    EvaluateRejectionSampleParamsOverrides, EvaluateRejectionSamplePayloadOverrides,
    build_compute_masked_round_params, build_compute_masked_round_payload,
    build_evaluate_rejection_sample_params, build_evaluate_rejection_sample_payload,
};

/// Covers: CR-09@v2, BRANCH-MASK-ROUND-SHAPE-MISMATCH, BRANCH-MASK-ROUND-UNCOMPRESSED-SUCCESS, BRANCH-MASK-ROUND-DECOMPOSED-SUCCESS
/// Contract: compute_masked_commitment_round validates matrix/mask shapes and evaluates uncompressed (gamma_cut == 0) and Decompose_q (gamma_cut > 0) rounds.
/// Arrange: Subring128 Regime A (gamma_cut == 0) and Regime B (gamma_cut > 0) parameters, wrong-degree y_1 mask, and valid y_1/y_2 masks.
/// Act: invoke compute_masked_commitment_round on wrong-degree y_1, uncompressed Regime A, and decomposed Regime B.
/// Assert: wrong-degree y_1 returns DegreeMismatch, Regime A emits zero w_low, and Regime B emits w_low bounded within [-gamma_cut / 2, gamma_cut / 2].
#[test]
fn compute_masked_commitment_round_validates_shapes_and_evaluates_uncompressed_and_decomposed_w() {
    // Arrange
    let engine = build_abdlop_commitment_engine(
        build_lattice_ring_engine(LatticeRingEngineConstructorParamsOverrides),
        build_discrete_gaussian_engine(DiscreteGaussianEngineConstructorParamsOverrides),
        AbdlopCommitmentEngineConstructorParamsOverrides::default(),
    );
    let d128_ring = build_abdlop_modulus_ring(AbdlopModulusRingConstructorParamsOverrides {
        source: Some(AbdlopModulusRingSource::SinglePrime(
            build_prime_ring_descriptor(PrimeRingDescriptorConstructorParamsOverrides {
                degree: Some(CyclotomicDegree::Subring128),
                modulus: Some(E77_SET1_Q),
            }),
        )),
    });
    let reg_a = build_abdlop_parameter_set(AbdlopParameterSetConstructorParamsOverrides {
        regime: Some(AbdlopBindingRegime::StatisticallyBindingRegimeA),
        modulus_ring: Some(d128_ring.clone()),
        ..Default::default()
    });
    let reg_b = build_abdlop_parameter_set(AbdlopParameterSetConstructorParamsOverrides {
        regime: Some(AbdlopBindingRegime::CompressingRegimeB),
        modulus_ring: Some(d128_ring),
        ..Default::default()
    });
    let matrix_a = build_abdlop_public_matrix(AbdlopPublicMatrixOverrides {
        abdlop: Some(reg_a.clone()),
        ..Default::default()
    });
    let matrix_b = build_abdlop_public_matrix(AbdlopPublicMatrixOverrides {
        abdlop: Some(reg_b.clone()),
        ..Default::default()
    });
    let wrong_deg_y1 = vec![
        build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
            degree: Some(CyclotomicDegree::Primary256),
            coefficients: None,
        });
        reg_b.ajtai_cols_m1()
    ];
    let y1_b = build_seeded_abdlop_witness_vector(build_seeded_abdlop_witness_params(
        SeededAbdlopWitnessParamsOverrides {
            degree: Some(CyclotomicDegree::Subring128),
            polynomial_count: Some(reg_b.ajtai_cols_m1()),
            max_abs_coeff: Some(50),
            ..Default::default()
        },
    ));
    let y2_b = build_seeded_abdlop_witness_vector(build_seeded_abdlop_witness_params(
        SeededAbdlopWitnessParamsOverrides {
            degree: Some(CyclotomicDegree::Subring128),
            polynomial_count: Some(reg_b.randomness_cols_m2()),
            max_abs_coeff: Some(50),
            sample_index: Some(1),
            ..Default::default()
        },
    ));
    let y1_a = build_seeded_abdlop_witness_vector(build_seeded_abdlop_witness_params(
        SeededAbdlopWitnessParamsOverrides {
            degree: Some(CyclotomicDegree::Subring128),
            polynomial_count: Some(reg_a.ajtai_cols_m1()),
            max_abs_coeff: Some(50),
            ..Default::default()
        },
    ));
    let y2_a = build_seeded_abdlop_witness_vector(build_seeded_abdlop_witness_params(
        SeededAbdlopWitnessParamsOverrides {
            degree: Some(CyclotomicDegree::Subring128),
            polynomial_count: Some(reg_a.randomness_cols_m2()),
            max_abs_coeff: Some(50),
            sample_index: Some(2),
            ..Default::default()
        },
    ));

    // Act
    let deg_err = engine.compute_masked_commitment_round(
        build_compute_masked_round_params(ComputeMaskedRoundParamsOverrides {
            abdlop: Some(reg_b.clone()),
        }),
        build_compute_masked_round_payload(
            &matrix_b,
            &wrong_deg_y1,
            &y2_b,
            ComputeMaskedRoundPayloadOverrides,
        ),
    );
    let round_a = engine
        .compute_masked_commitment_round(
            build_compute_masked_round_params(ComputeMaskedRoundParamsOverrides {
                abdlop: Some(reg_a.clone()),
            }),
            build_compute_masked_round_payload(
                &matrix_a,
                &y1_a,
                &y2_a,
                ComputeMaskedRoundPayloadOverrides,
            ),
        )
        .expect("Regime A masked round valid")
        .masked_round;
    let round_b = engine
        .compute_masked_commitment_round(
            build_compute_masked_round_params(ComputeMaskedRoundParamsOverrides {
                abdlop: Some(reg_b.clone()),
            }),
            build_compute_masked_round_payload(
                &matrix_b,
                &y1_b,
                &y2_b,
                ComputeMaskedRoundPayloadOverrides,
            ),
        )
        .expect("Regime B masked round valid")
        .masked_round;

    // Assert
    assert_eq!(
        deg_err,
        Err(AbdlopCommitmentError::DegreeMismatch {
            expected_degree: CyclotomicDegree::Subring128,
            actual_degree: CyclotomicDegree::Primary256,
        })
    );
    assert_eq!(round_a.w_high_or_full().len(), reg_a.ajtai_rows_n());
    assert!(
        round_a
            .w_low()
            .iter()
            .all(|p| p.coefficients().iter().all(|&c| c == 0))
    );
    let half_gamma = i64::try_from(reg_b.gamma_cut() / 2).expect("half gamma fits i64");
    assert!(round_b.w_low().iter().all(|p| {
        p.coefficients()
            .iter()
            .all(|&c| c >= -half_gamma && c <= half_gamma)
    }));
} // compute_masked_commitment_round_validates_shapes_and_evaluates_uncompressed_and_decomposed_w

/// Covers: CR-09@v2, X29, BRANCH-REJECTION-INPUT-INVALID, BRANCH-REJECTION-ABORTED, BRANCH-REJECTION-ACCEPTED
/// Contract: evaluate_rejection_sample enforces seed/tag/vector bounds, aborts negative OneTimeSignRej2 inner products and oversized shifts, and accepts valid trials across Rej1/Rej2/Rej0.
/// Arrange: invalid 16-byte seed, empty domain tag, mismatched z/v lengths, negative <z, v> under OneTimeSignRej2, and zero-shift / aligned vectors across Rej1, Rej2, and Rej0.
/// Act: invoke evaluate_rejection_sample on invalid inputs, negative <z, v>, and multi-trial stream_counter sweep across all 3 modes.
/// Assert: invalid inputs return exact framing/length errors, negative <z, v> returns RejectionSampleAborted(OneTimeSignRej2), and all 3 modes reach Ok(EvaluateRejectionSampleSuccessReturn).
#[test]
fn evaluate_rejection_sample_validates_inputs_aborts_negative_rej2_and_accepts_all_three_modes() {
    // Arrange
    let engine = build_abdlop_commitment_engine(
        build_lattice_ring_engine(LatticeRingEngineConstructorParamsOverrides),
        build_discrete_gaussian_engine(DiscreteGaussianEngineConstructorParamsOverrides),
        AbdlopCommitmentEngineConstructorParamsOverrides::default(),
    );
    let short_seed = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::HolderSeed {
            declared_byte_length: 16,
        }),
        secret_bytes: Some(vec![0x11_u8; 16]),
    });
    let seed = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::HolderSeed {
            declared_byte_length: MIN_SAMPLER_SEED_BYTE_LENGTH,
        }),
        secret_bytes: Some(DEFAULT_ABDLOP_TEST_SEED.to_vec()),
    });
    let width = build_gaussian_width(GaussianWidthConstructorParamsOverrides {
        numerator: Some(128),
        denominator: Some(1),
    });
    let mut z_neg = vec![0_i64; 128];
    z_neg[0] = -10;
    let mut v_pos = vec![0_i64; 128];
    v_pos[0] = 5;
    let z_neg_poly = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Subring128),
        coefficients: Some(z_neg),
    });
    let v_pos_poly = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Subring128),
        coefficients: Some(v_pos),
    });
    let zero_poly = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Subring128),
        coefficients: Some(vec![0_i64; 128]),
    });

    // Act
    let seed_err = engine.evaluate_rejection_sample(
        build_evaluate_rejection_sample_params(EvaluateRejectionSampleParamsOverrides {
            degree: Some(CyclotomicDegree::Subring128),
            ..Default::default()
        }),
        build_evaluate_rejection_sample_payload(
            &short_seed,
            DEFAULT_ABDLOP_DOMAIN_TAG,
            std::slice::from_ref(&zero_poly),
            std::slice::from_ref(&zero_poly),
            EvaluateRejectionSamplePayloadOverrides,
        ),
    );
    let empty_tag_err = engine.evaluate_rejection_sample(
        build_evaluate_rejection_sample_params(EvaluateRejectionSampleParamsOverrides {
            degree: Some(CyclotomicDegree::Subring128),
            ..Default::default()
        }),
        build_evaluate_rejection_sample_payload(
            &seed,
            b"",
            std::slice::from_ref(&zero_poly),
            std::slice::from_ref(&zero_poly),
            EvaluateRejectionSamplePayloadOverrides,
        ),
    );
    let len_err = engine.evaluate_rejection_sample(
        build_evaluate_rejection_sample_params(EvaluateRejectionSampleParamsOverrides {
            degree: Some(CyclotomicDegree::Subring128),
            ..Default::default()
        }),
        build_evaluate_rejection_sample_payload(
            &seed,
            DEFAULT_ABDLOP_DOMAIN_TAG,
            &[],
            std::slice::from_ref(&zero_poly),
            EvaluateRejectionSamplePayloadOverrides,
        ),
    );
    let neg_ip_abort = engine.evaluate_rejection_sample(
        build_evaluate_rejection_sample_params(EvaluateRejectionSampleParamsOverrides {
            degree: Some(CyclotomicDegree::Subring128),
            mode: Some(RejectionSamplingMode::OneTimeSignRej2),
            width: Some(width),
            stream_counter: Some(0),
        }),
        build_evaluate_rejection_sample_payload(
            &seed,
            DEFAULT_ABDLOP_DOMAIN_TAG,
            std::slice::from_ref(&z_neg_poly),
            std::slice::from_ref(&v_pos_poly),
            EvaluateRejectionSamplePayloadOverrides,
        ),
    );

    let mut accepted_modes = Vec::new();
    for mode in RejectionSamplingMode::ALL {
        let mut saw_accept = false;
        for counter in 0..32_u64 {
            let res = engine.evaluate_rejection_sample(
                build_evaluate_rejection_sample_params(EvaluateRejectionSampleParamsOverrides {
                    degree: Some(CyclotomicDegree::Subring128),
                    mode: Some(mode),
                    width: Some(width),
                    stream_counter: Some(counter),
                }),
                build_evaluate_rejection_sample_payload(
                    &seed,
                    DEFAULT_ABDLOP_DOMAIN_TAG,
                    std::slice::from_ref(&v_pos_poly),
                    std::slice::from_ref(&v_pos_poly),
                    EvaluateRejectionSamplePayloadOverrides,
                ),
            );
            if let Ok(ok) = res {
                assert_eq!(ok.mode, mode);
                saw_accept = true;
                break;
            }
        }
        accepted_modes.push(saw_accept);
    }

    // Assert
    assert_eq!(
        seed_err,
        Err(AbdlopCommitmentError::SeedByteLengthOutOfBounds {
            min_byte_length: MIN_SAMPLER_SEED_BYTE_LENGTH,
            max_byte_length: MAX_SAMPLER_SEED_BYTE_LENGTH,
            actual_byte_length: 16,
        })
    );
    assert_eq!(empty_tag_err, Err(AbdlopCommitmentError::EmptyDomainTag));
    assert_eq!(
        len_err,
        Err(AbdlopCommitmentError::VectorLengthMismatch {
            expected_length: 1,
            actual_length: 0,
        })
    );
    assert_eq!(
        neg_ip_abort,
        Err(AbdlopCommitmentError::RejectionSampleAborted {
            mode: RejectionSamplingMode::OneTimeSignRej2,
        })
    );
    assert_eq!(accepted_modes, vec![true, true, true]);
} // evaluate_rejection_sample_validates_inputs_aborts_negative_rej2_and_accepts_all_three_modes
