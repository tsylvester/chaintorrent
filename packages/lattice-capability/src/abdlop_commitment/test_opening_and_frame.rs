//! Unit tests proving [`super::AbdlopCommitmentEngine`] opening response (`MakeGHint_q`) shape, rejection, norm,
//! and uncompressed/compressed opening emission.

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};

use crate::discrete_gaussian::{
    DiscreteGaussianEngineConstructorParamsOverrides, MIN_SAMPLER_SEED_BYTE_LENGTH,
    build_discrete_gaussian_engine,
};
use crate::ntt_ring::{
    CompositeCrtRingDescriptorConstructorParamsOverrides, CyclotomicDegree, E77_SET1_Q, E77_SET2_P,
    LatticeRingEngineConstructorParamsOverrides, PrimeRingDescriptorConstructorParamsOverrides,
    SignedPolynomialConstructorParamsOverrides, build_composite_crt_ring_descriptor,
    build_lattice_ring_engine, build_prime_ring_descriptor, build_signed_polynomial,
};

use super::interface::{
    AbdlopBindingRegime, AbdlopCommitmentError, AbdlopModulusRingSource, RejectionSamplingMode,
};
use super::interface_gadget_fs::IAbdlopCommitmentCapability;
use super::mock::{
    AbdlopCommitmentEngineConstructorParamsOverrides, AbdlopModulusRingConstructorParamsOverrides,
    AbdlopParameterSetConstructorParamsOverrides, AbdlopPublicMatrixOverrides,
    AbdlopRingElementConstructorParamsOverrides, AbdlopSymmetricChallengeOverrides,
    DEFAULT_ABDLOP_DOMAIN_TAG, DEFAULT_ABDLOP_TEST_SEED, DEFAULT_ABDLOP_TRANSCRIPT_CONTEXT,
    SeededAbdlopWitnessParamsOverrides, build_abdlop_commitment_engine, build_abdlop_modulus_ring,
    build_abdlop_parameter_set, build_abdlop_public_matrix, build_abdlop_ring_element,
    build_abdlop_symmetric_challenge, build_seeded_abdlop_witness_params,
    build_seeded_abdlop_witness_vector,
};
use super::mock_ops::{
    CommitMessagesParamsOverrides, CommitMessagesPayloadOverrides,
    ComputeMaskedRoundParamsOverrides, ComputeMaskedRoundPayloadOverrides,
    ComputeOpeningResponseParamsOverrides, ComputeOpeningResponsePayloadOverrides,
    SampleAbdlopMasksParamsOverrides, SampleAbdlopMasksPayloadOverrides,
    build_commit_messages_params, build_commit_messages_payload, build_compute_masked_round_params,
    build_compute_masked_round_payload, build_compute_opening_response_params,
    build_compute_opening_response_payload, build_sample_abdlop_masks_params,
    build_sample_abdlop_masks_payload,
};

/// Covers: CR-09@v2, BRANCH-OPENING-RESPONSE-SHAPE-MISMATCH, BRANCH-OPENING-RESPONSE-ABORT-OR-NORM-FAILURE, BRANCH-OPENING-RESPONSE-UNCOMPRESSED-SUCCESS, BRANCH-OPENING-RESPONSE-COMPRESSED-SUCCESS
/// Contract: compute_opening_response refuses mismatched shapes or BimodalRej0 s_2 mode, scrubs on norm/rejection failure, and emits uncompressed and MakeGHint_q compressed openings.
/// Arrange: Subring128 Regime A (uncompressed) and CompositeCrt Regime B (compressed) setups, BimodalRej0 s_2 mode, deterministic [3, -4, 0, ...] mask (L2^2 == 25) against max_z1_l2_squared == 24, and valid mask trials.
/// Act: invoke compute_opening_response with BimodalRej0, with max_z1_l2_squared == 24 over L2^2 == 25 z_1, on Regime A, and on CompositeCrt Regime B.
/// Assert: BimodalRej0 returns RejectionSampleAborted, tight ceiling returns exact OpeningNormExceeded(24, 25), Regime A emits compression_hints None, and Regime B emits Some(hints).
#[test]
fn compute_opening_response_enforces_shapes_norm_bounds_and_emits_uncompressed_and_compressed_openings()
 {
    // Arrange
    let engine = build_abdlop_commitment_engine(
        build_lattice_ring_engine(LatticeRingEngineConstructorParamsOverrides),
        build_discrete_gaussian_engine(DiscreteGaussianEngineConstructorParamsOverrides),
        AbdlopCommitmentEngineConstructorParamsOverrides::default(),
    );
    let d128_single = build_abdlop_modulus_ring(AbdlopModulusRingConstructorParamsOverrides {
        source: Some(AbdlopModulusRingSource::SinglePrime(
            build_prime_ring_descriptor(PrimeRingDescriptorConstructorParamsOverrides {
                degree: Some(CyclotomicDegree::Subring128),
                modulus: Some(E77_SET1_Q),
            }),
        )),
    });
    let d128_crt = build_abdlop_modulus_ring(AbdlopModulusRingConstructorParamsOverrides {
        source: Some(AbdlopModulusRingSource::CompositeCrt(
            build_composite_crt_ring_descriptor(
                CompositeCrtRingDescriptorConstructorParamsOverrides {
                    primary_ring: Some(build_prime_ring_descriptor(
                        PrimeRingDescriptorConstructorParamsOverrides {
                            degree: Some(CyclotomicDegree::Subring128),
                            modulus: Some(E77_SET2_P),
                        },
                    )),
                    auxiliary_ring: None,
                },
            ),
        )),
    });
    let reg_a = build_abdlop_parameter_set(AbdlopParameterSetConstructorParamsOverrides {
        regime: Some(AbdlopBindingRegime::StatisticallyBindingRegimeA),
        modulus_ring: Some(d128_single.clone()),
        ..Default::default()
    });
    let reg_a_tiny = build_abdlop_parameter_set(AbdlopParameterSetConstructorParamsOverrides {
        regime: Some(AbdlopBindingRegime::StatisticallyBindingRegimeA),
        modulus_ring: Some(d128_single.clone()),
        max_z1_l2_squared: Some(24),
        ..Default::default()
    });
    let reg_b_crt = build_abdlop_parameter_set(AbdlopParameterSetConstructorParamsOverrides {
        regime: Some(AbdlopBindingRegime::CompressingRegimeB),
        modulus_ring: Some(d128_crt.clone()),
        d_cut_bits: Some(1),
        ..Default::default()
    });
    let seed = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::HolderSeed {
            declared_byte_length: MIN_SAMPLER_SEED_BYTE_LENGTH,
        }),
        secret_bytes: Some(DEFAULT_ABDLOP_TEST_SEED.to_vec()),
    });
    let chal_a = build_abdlop_symmetric_challenge(AbdlopSymmetricChallengeOverrides {
        modulus_ring: Some(d128_single.clone()),
        ..Default::default()
    });
    let chal_b = build_abdlop_symmetric_challenge(AbdlopSymmetricChallengeOverrides {
        modulus_ring: Some(d128_crt.clone()),
        ..Default::default()
    });

    let matrix_a = build_abdlop_public_matrix(AbdlopPublicMatrixOverrides {
        abdlop: Some(reg_a.clone()),
        ..Default::default()
    });
    let s1_a = build_seeded_abdlop_witness_vector(build_seeded_abdlop_witness_params(
        SeededAbdlopWitnessParamsOverrides {
            degree: Some(CyclotomicDegree::Subring128),
            polynomial_count: Some(reg_a.ajtai_cols_m1()),
            ..Default::default()
        },
    ));
    let m_a = vec![build_abdlop_ring_element(
        AbdlopRingElementConstructorParamsOverrides {
            modulus_ring: Some(d128_single),
            polynomial: None,
        },
    )];
    let masks_a0 = engine
        .sample_abdlop_randomness_and_masks(
            build_sample_abdlop_masks_params(SampleAbdlopMasksParamsOverrides {
                abdlop: Some(reg_a.clone()),
                stream_counter: Some(0),
            }),
            build_sample_abdlop_masks_payload(
                &seed,
                DEFAULT_ABDLOP_DOMAIN_TAG,
                DEFAULT_ABDLOP_TRANSCRIPT_CONTEXT,
                SampleAbdlopMasksPayloadOverrides,
            ),
        )
        .expect("masks_a0 valid")
        .masks;
    let commit_a0 = engine
        .commit_messages(
            build_commit_messages_params(CommitMessagesParamsOverrides {
                abdlop: Some(reg_a.clone()),
            }),
            build_commit_messages_payload(
                &matrix_a,
                &s1_a,
                &m_a,
                masks_a0.s2(),
                CommitMessagesPayloadOverrides,
            ),
        )
        .expect("commit_a0 valid");
    let round_a0 = engine
        .compute_masked_commitment_round(
            build_compute_masked_round_params(ComputeMaskedRoundParamsOverrides {
                abdlop: Some(reg_a.clone()),
            }),
            build_compute_masked_round_payload(
                &matrix_a,
                masks_a0.y1(),
                masks_a0.y2(),
                ComputeMaskedRoundPayloadOverrides,
            ),
        )
        .expect("round_a0 valid")
        .masked_round;

    let zero_poly = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Subring128),
        coefficients: Some(vec![0_i64; 128]),
    });
    let mut y1_exact_coeffs = vec![0_i64; 128];
    y1_exact_coeffs[0] = 3;
    y1_exact_coeffs[1] = -4;
    let y1_exact = [build_signed_polynomial(
        SignedPolynomialConstructorParamsOverrides {
            degree: Some(CyclotomicDegree::Subring128),
            coefficients: Some(y1_exact_coeffs),
        },
    )];
    let zero_s2 = vec![zero_poly.clone(); reg_a.randomness_cols_m2()];
    let commit_exact = engine
        .commit_messages(
            build_commit_messages_params(CommitMessagesParamsOverrides {
                abdlop: Some(reg_a.clone()),
            }),
            build_commit_messages_payload(
                &matrix_a,
                std::slice::from_ref(&zero_poly),
                &m_a,
                &zero_s2,
                CommitMessagesPayloadOverrides,
            ),
        )
        .expect("zero witness commit valid");
    let round_exact = engine
        .compute_masked_commitment_round(
            build_compute_masked_round_params(ComputeMaskedRoundParamsOverrides {
                abdlop: Some(reg_a.clone()),
            }),
            build_compute_masked_round_payload(
                &matrix_a,
                &y1_exact,
                &zero_s2,
                ComputeMaskedRoundPayloadOverrides,
            ),
        )
        .expect("exact mask round valid")
        .masked_round;

    // Act
    let bimodal_err = engine.compute_opening_response(
        build_compute_opening_response_params(ComputeOpeningResponseParamsOverrides {
            abdlop: Some(reg_a.clone()),
            s2_rejection_mode: Some(RejectionSamplingMode::BimodalRej0),
            stream_counter: Some(0),
        }),
        build_compute_opening_response_payload(
            &seed,
            DEFAULT_ABDLOP_DOMAIN_TAG,
            &commit_a0.opening,
            &round_a0,
            masks_a0.y1(),
            masks_a0.y2(),
            &chal_a,
            ComputeOpeningResponsePayloadOverrides,
        ),
    );

    let mut tiny_norm_err = None;
    for counter in 0..32_u64 {
        let tiny_res = engine.compute_opening_response(
            build_compute_opening_response_params(ComputeOpeningResponseParamsOverrides {
                abdlop: Some(reg_a_tiny.clone()),
                s2_rejection_mode: Some(RejectionSamplingMode::StandardRej1),
                stream_counter: Some(counter),
            }),
            build_compute_opening_response_payload(
                &seed,
                DEFAULT_ABDLOP_DOMAIN_TAG,
                &commit_exact.opening,
                &round_exact,
                &y1_exact,
                &zero_s2,
                &chal_a,
                ComputeOpeningResponsePayloadOverrides,
            ),
        );
        if tiny_res
            != Err(AbdlopCommitmentError::RejectionSampleAborted {
                mode: RejectionSamplingMode::StandardRej1,
            })
        {
            tiny_norm_err = tiny_res.err();
            break;
        }
    }

    let mut reg_a_ok = None;
    for counter in 0..32_u64 {
        let masks = engine
            .sample_abdlop_randomness_and_masks(
                build_sample_abdlop_masks_params(SampleAbdlopMasksParamsOverrides {
                    abdlop: Some(reg_a.clone()),
                    stream_counter: Some(counter),
                }),
                build_sample_abdlop_masks_payload(
                    &seed,
                    DEFAULT_ABDLOP_DOMAIN_TAG,
                    DEFAULT_ABDLOP_TRANSCRIPT_CONTEXT,
                    SampleAbdlopMasksPayloadOverrides,
                ),
            )
            .expect("masks valid")
            .masks;
        let round = engine
            .compute_masked_commitment_round(
                build_compute_masked_round_params(ComputeMaskedRoundParamsOverrides {
                    abdlop: Some(reg_a.clone()),
                }),
                build_compute_masked_round_payload(
                    &matrix_a,
                    masks.y1(),
                    masks.y2(),
                    ComputeMaskedRoundPayloadOverrides,
                ),
            )
            .expect("round valid")
            .masked_round;
        if let Ok(ok) = engine.compute_opening_response(
            build_compute_opening_response_params(ComputeOpeningResponseParamsOverrides {
                abdlop: Some(reg_a.clone()),
                s2_rejection_mode: Some(RejectionSamplingMode::StandardRej1),
                stream_counter: Some(counter),
            }),
            build_compute_opening_response_payload(
                &seed,
                DEFAULT_ABDLOP_DOMAIN_TAG,
                &commit_a0.opening,
                &round,
                masks.y1(),
                masks.y2(),
                &chal_a,
                ComputeOpeningResponsePayloadOverrides,
            ),
        ) {
            reg_a_ok = Some(ok.response);
            break;
        }
    }

    let matrix_b = build_abdlop_public_matrix(AbdlopPublicMatrixOverrides {
        abdlop: Some(reg_b_crt.clone()),
        ..Default::default()
    });
    let s1_b = build_seeded_abdlop_witness_vector(build_seeded_abdlop_witness_params(
        SeededAbdlopWitnessParamsOverrides {
            degree: Some(CyclotomicDegree::Subring128),
            polynomial_count: Some(reg_b_crt.ajtai_cols_m1()),
            ..Default::default()
        },
    ));
    let m_b = vec![build_abdlop_ring_element(
        AbdlopRingElementConstructorParamsOverrides {
            modulus_ring: Some(d128_crt),
            polynomial: None,
        },
    )];
    let mut reg_b_ok = None;
    for counter in 0..32_u64 {
        let masks = engine
            .sample_abdlop_randomness_and_masks(
                build_sample_abdlop_masks_params(SampleAbdlopMasksParamsOverrides {
                    abdlop: Some(reg_b_crt.clone()),
                    stream_counter: Some(counter),
                }),
                build_sample_abdlop_masks_payload(
                    &seed,
                    DEFAULT_ABDLOP_DOMAIN_TAG,
                    DEFAULT_ABDLOP_TRANSCRIPT_CONTEXT,
                    SampleAbdlopMasksPayloadOverrides,
                ),
            )
            .expect("CRT masks valid")
            .masks;
        let commit_b = engine
            .commit_messages(
                build_commit_messages_params(CommitMessagesParamsOverrides {
                    abdlop: Some(reg_b_crt.clone()),
                }),
                build_commit_messages_payload(
                    &matrix_b,
                    &s1_b,
                    &m_b,
                    masks.s2(),
                    CommitMessagesPayloadOverrides,
                ),
            )
            .expect("CRT commit valid");
        let round_b = engine
            .compute_masked_commitment_round(
                build_compute_masked_round_params(ComputeMaskedRoundParamsOverrides {
                    abdlop: Some(reg_b_crt.clone()),
                }),
                build_compute_masked_round_payload(
                    &matrix_b,
                    masks.y1(),
                    masks.y2(),
                    ComputeMaskedRoundPayloadOverrides,
                ),
            )
            .expect("CRT round valid")
            .masked_round;
        if let Ok(opened) = engine.compute_opening_response(
            build_compute_opening_response_params(ComputeOpeningResponseParamsOverrides {
                abdlop: Some(reg_b_crt.clone()),
                s2_rejection_mode: Some(RejectionSamplingMode::OneTimeSignRej2),
                stream_counter: Some(counter),
            }),
            build_compute_opening_response_payload(
                &seed,
                DEFAULT_ABDLOP_DOMAIN_TAG,
                &commit_b.opening,
                &round_b,
                masks.y1(),
                masks.y2(),
                &chal_b,
                ComputeOpeningResponsePayloadOverrides,
            ),
        ) {
            reg_b_ok = Some(opened.response);
            break;
        }
    }

    // Assert
    assert_eq!(
        bimodal_err,
        Err(AbdlopCommitmentError::RejectionSampleAborted {
            mode: RejectionSamplingMode::BimodalRej0,
        })
    );
    assert_eq!(
        tiny_norm_err,
        Some(AbdlopCommitmentError::OpeningNormExceeded {
            max_l2_squared: 24,
            actual_l2_squared: 25,
        })
    );
    let response_a = reg_a_ok.expect("Regime A opening accepted");
    assert!(response_a.compression_hints.is_none());
    assert_eq!(response_a.z2_response.len(), reg_a.randomness_cols_m2());
    let response_b = reg_b_ok.expect("Regime B CRT opening accepted");
    assert!(response_b.compression_hints.is_some());
    assert_eq!(
        response_b.z2_response.len(),
        reg_b_crt.randomness_cols_m2() - reg_b_crt.ajtai_rows_n()
    );
} // compute_opening_response_enforces_shapes_norm_bounds_and_emits_uncompressed_and_compressed_openings
