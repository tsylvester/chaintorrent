//! Unit tests proving [`super::AbdlopCommitmentEngine`] matrix expansion, randomness/mask sampling, and uncompressed
//! and `Power2Round_q` commitment evaluation.

#![allow(clippy::expect_used)]

use std::error::Error;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};

use crate::discrete_gaussian::{
    DiscreteGaussianEngineConstructorParamsOverrides, DiscreteGaussianError,
    MAX_DOMAIN_TAG_BYTE_LENGTH, MAX_SAMPLER_SEED_BYTE_LENGTH, MIN_SAMPLER_SEED_BYTE_LENGTH,
    build_discrete_gaussian_engine,
};
use crate::ntt_ring::{
    CyclotomicDegree, E77_SET1_Q, LatticeRingEngineConstructorParamsOverrides,
    PrimeRingDescriptorConstructorParamsOverrides, SignedPolynomialConstructorParamsOverrides,
    build_lattice_ring_engine, build_prime_ring_descriptor, build_signed_polynomial,
};

use super::interface::{AbdlopBindingRegime, AbdlopCommitmentError, AbdlopModulusRingSource};
use super::interface_gadget_fs::IAbdlopCommitmentCapability;
use super::mock::{
    AbdlopCommitmentEngineConstructorParamsOverrides, AbdlopModulusRingConstructorParamsOverrides,
    AbdlopParameterSetConstructorParamsOverrides, AbdlopPublicMatrixOverrides,
    AbdlopRingElementConstructorParamsOverrides, DEFAULT_ABDLOP_DOMAIN_TAG,
    DEFAULT_ABDLOP_TEST_SEED, DEFAULT_ABDLOP_TRANSCRIPT_CONTEXT,
    SeededAbdlopWitnessParamsOverrides, build_abdlop_commitment_engine, build_abdlop_modulus_ring,
    build_abdlop_parameter_set, build_abdlop_public_matrix, build_abdlop_ring_element,
    build_seeded_abdlop_witness_params, build_seeded_abdlop_witness_vector,
};
use super::mock_ops::{
    CommitMessagesParamsOverrides, CommitMessagesPayloadOverrides,
    ExpandPublicMatrixParamsOverrides, ExpandPublicMatrixPayloadOverrides,
    SampleAbdlopMasksParamsOverrides, SampleAbdlopMasksPayloadOverrides,
    build_commit_messages_params, build_commit_messages_payload, build_expand_public_matrix_params,
    build_expand_public_matrix_payload, build_sample_abdlop_masks_params,
    build_sample_abdlop_masks_payload,
};

/// Covers: CR-09@v2, BRANCH-ENGINE-NEW, BRANCH-EXPAND-MATRIX-DOMAIN-TAG-INVALID, BRANCH-EXPAND-MATRIX-SUCCESS
/// Contract: AbdlopCommitmentEngine::new constructs a deterministic engine and expand_public_matrix enforces domain-tag bounds and deterministic expansion.
/// Arrange: Subring128 ABDLOP parameter set, empty and over-limit (257-byte) domain tags, and two distinct valid domain tags.
/// Act: construct AbdlopCommitmentEngine via new and call expand_public_matrix on invalid tags and twice on valid tags.
/// Assert: empty and 257-byte tags return EmptyDomainTag and DomainTagExceedsMaximum, while valid tags expand (n, m_1), (n, m_2-n), (ell, m_2-n) deterministically with domain separation.
#[test]
fn expand_public_matrix_validates_domain_tag_and_expands_deterministic_separated_matrices() {
    // Arrange
    let d128_ring = build_abdlop_modulus_ring(AbdlopModulusRingConstructorParamsOverrides {
        source: Some(AbdlopModulusRingSource::SinglePrime(
            build_prime_ring_descriptor(PrimeRingDescriptorConstructorParamsOverrides {
                degree: Some(CyclotomicDegree::Subring128),
                modulus: Some(E77_SET1_Q),
            }),
        )),
    });
    let abdlop = build_abdlop_parameter_set(AbdlopParameterSetConstructorParamsOverrides {
        modulus_ring: Some(d128_ring),
        ..Default::default()
    });
    let engine = build_abdlop_commitment_engine(
        build_lattice_ring_engine(LatticeRingEngineConstructorParamsOverrides),
        build_discrete_gaussian_engine(DiscreteGaussianEngineConstructorParamsOverrides),
        AbdlopCommitmentEngineConstructorParamsOverrides::default(),
    );
    let over_tag = vec![0x61_u8; MAX_DOMAIN_TAG_BYTE_LENGTH + 1];
    let params = build_expand_public_matrix_params(ExpandPublicMatrixParamsOverrides {
        abdlop: Some(abdlop.clone()),
        matrix_seed: Some(DEFAULT_ABDLOP_TEST_SEED),
    });

    // Act
    let empty_err = engine.expand_public_matrix(
        params.clone(),
        build_expand_public_matrix_payload(b"", ExpandPublicMatrixPayloadOverrides),
    );
    let over_err = engine.expand_public_matrix(
        params.clone(),
        build_expand_public_matrix_payload(&over_tag, ExpandPublicMatrixPayloadOverrides),
    );
    let m1 = engine
        .expand_public_matrix(
            params.clone(),
            build_expand_public_matrix_payload(b"domain-a", ExpandPublicMatrixPayloadOverrides),
        )
        .expect("domain-a valid")
        .matrix;
    let m1_replay = engine
        .expand_public_matrix(
            params.clone(),
            build_expand_public_matrix_payload(b"domain-a", ExpandPublicMatrixPayloadOverrides),
        )
        .expect("domain-a replay valid")
        .matrix;
    let m2 = engine
        .expand_public_matrix(
            params,
            build_expand_public_matrix_payload(b"domain-b", ExpandPublicMatrixPayloadOverrides),
        )
        .expect("domain-b valid")
        .matrix;

    // Assert
    assert_eq!(empty_err, Err(AbdlopCommitmentError::EmptyDomainTag));
    assert_eq!(
        over_err,
        Err(AbdlopCommitmentError::DomainTagExceedsMaximum {
            max_byte_length: MAX_DOMAIN_TAG_BYTE_LENGTH,
            actual_byte_length: MAX_DOMAIN_TAG_BYTE_LENGTH + 1,
        })
    );
    assert_eq!(m1, m1_replay);
    assert_ne!(m1, m2);
    assert_eq!(m1.parameters(), &abdlop);
    assert_eq!(m1.a1_rows().len(), abdlop.ajtai_rows_n());
    assert_eq!(m1.a1_rows()[0].len(), abdlop.ajtai_cols_m1());
    assert_eq!(m1.a2_prime_rows().len(), abdlop.ajtai_rows_n());
    assert_eq!(m1.b1_rows().len(), abdlop.bdlop_rows_ell());
} // expand_public_matrix_validates_domain_tag_and_expands_deterministic_separated_matrices

/// Covers: CR-09@v2, BRANCH-SAMPLE-MASKS-DELEGATION-FAILURE, BRANCH-SAMPLE-MASKS-SUCCESS
/// Contract: sample_abdlop_randomness_and_masks surfaces DiscreteGaussianError intact on invalid framing and samples role-separated s_2, y_1, y_2, y_e vectors.
/// Arrange: Subring128 parameter sets with nu == 1 (ternary) and nu == 2 (CBD_2), 16-byte undersized seed, and 32-byte valid seed including 256-byte boundary domain_tag.
/// Act: invoke sample_abdlop_randomness_and_masks with undersized seed and with valid seed across nu == 1 and nu == 2.
/// Assert: undersized seed returns DiscreteGaussian(SeedByteLengthOutOfBounds) recoverable via Error::source, while valid draws satisfy ternary/CBD_2 bounds and exact vector lengths.
#[test]
fn sample_abdlop_randomness_and_masks_surfaces_delegation_errors_and_samples_ternary_and_cbd2() {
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
    let abdlop_nu1 = build_abdlop_parameter_set(AbdlopParameterSetConstructorParamsOverrides {
        modulus_ring: Some(d128_ring.clone()),
        randomness_bound_nu: Some(1),
        ..Default::default()
    });
    let abdlop_nu2 = build_abdlop_parameter_set(AbdlopParameterSetConstructorParamsOverrides {
        modulus_ring: Some(d128_ring),
        randomness_bound_nu: Some(2),
        ..Default::default()
    });
    let short_seed = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::HolderSeed {
            declared_byte_length: 16,
        }),
        secret_bytes: Some(vec![0x33_u8; 16]),
    });
    let valid_seed = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::HolderSeed {
            declared_byte_length: MIN_SAMPLER_SEED_BYTE_LENGTH,
        }),
        secret_bytes: Some(DEFAULT_ABDLOP_TEST_SEED.to_vec()),
    });
    let max_tag = vec![0x7A_u8; MAX_DOMAIN_TAG_BYTE_LENGTH];

    // Act
    let err_res = engine.sample_abdlop_randomness_and_masks(
        build_sample_abdlop_masks_params(SampleAbdlopMasksParamsOverrides {
            abdlop: Some(abdlop_nu1.clone()),
            stream_counter: Some(0),
        }),
        build_sample_abdlop_masks_payload(
            &short_seed,
            DEFAULT_ABDLOP_DOMAIN_TAG,
            DEFAULT_ABDLOP_TRANSCRIPT_CONTEXT,
            SampleAbdlopMasksPayloadOverrides,
        ),
    );
    let masks_nu1 = engine
        .sample_abdlop_randomness_and_masks(
            build_sample_abdlop_masks_params(SampleAbdlopMasksParamsOverrides {
                abdlop: Some(abdlop_nu1.clone()),
                stream_counter: Some(0),
            }),
            build_sample_abdlop_masks_payload(
                &valid_seed,
                &max_tag,
                DEFAULT_ABDLOP_TRANSCRIPT_CONTEXT,
                SampleAbdlopMasksPayloadOverrides,
            ),
        )
        .expect("nu=1 sampling valid")
        .masks;
    let masks_nu2 = engine
        .sample_abdlop_randomness_and_masks(
            build_sample_abdlop_masks_params(SampleAbdlopMasksParamsOverrides {
                abdlop: Some(abdlop_nu2),
                stream_counter: Some(1),
            }),
            build_sample_abdlop_masks_payload(
                &valid_seed,
                DEFAULT_ABDLOP_DOMAIN_TAG,
                DEFAULT_ABDLOP_TRANSCRIPT_CONTEXT,
                SampleAbdlopMasksPayloadOverrides,
            ),
        )
        .expect("nu=2 sampling valid")
        .masks;

    // Assert
    let expected_inner = DiscreteGaussianError::SeedByteLengthOutOfBounds {
        min_byte_length: MIN_SAMPLER_SEED_BYTE_LENGTH,
        max_byte_length: MAX_SAMPLER_SEED_BYTE_LENGTH,
        actual_byte_length: 16,
    };
    let err = err_res.expect_err("16-byte seed must fail");
    assert_eq!(
        err,
        AbdlopCommitmentError::DiscreteGaussian(expected_inner.clone())
    );
    assert_eq!(
        err.source()
            .and_then(|s| s.downcast_ref::<DiscreteGaussianError>()),
        Some(&expected_inner)
    );
    assert_eq!(masks_nu1.s2().len(), abdlop_nu1.randomness_cols_m2());
    assert_eq!(masks_nu1.y1().len(), abdlop_nu1.ajtai_cols_m1());
    assert_eq!(masks_nu1.y2().len(), abdlop_nu1.randomness_cols_m2());
    assert_eq!(masks_nu1.ye().len(), 1);
    assert!(
        masks_nu1
            .s2()
            .iter()
            .all(|p| p.coefficients().iter().all(|c| c.unsigned_abs() <= 1))
    );
    assert!(
        masks_nu2
            .s2()
            .iter()
            .all(|p| p.coefficients().iter().all(|c| c.unsigned_abs() <= 2))
    );
} // sample_abdlop_randomness_and_masks_surfaces_delegation_errors_and_samples_ternary_and_cbd2

/// Covers: CR-09@v2, BRANCH-COMMIT-DIMENSION-OR-RING-MISMATCH, BRANCH-COMMIT-RANDOMNESS-BOUND-EXCEEDED, BRANCH-COMMIT-UNCOMPRESSED-SUCCESS, BRANCH-COMMIT-COMPRESSED-SUCCESS
/// Contract: commit_messages enforces matrix/vector/degree/ring shapes and constant-time lowest-index s_2 bound nu, evaluating uncompressed and Power2Round_q commitments.
/// Arrange: Subring128 Regime A (uncompressed d_cut_bits == 0) and Regime B (compressed d_cut_bits == 2) parameters, wrong-length s_1, over-bound s_2 at (1, 3) and (2, 0), and valid witnesses.
/// Act: invoke commit_messages on mismatched inputs, over-bound s_2, uncompressed Regime A, and compressed Regime B.
/// Assert: mismatched s_1 returns VectorLengthMismatch, over-bound s_2 reports lowest (1, 3) omitting secret value, Regime A sets t_a_low == 0, and Regime B decomposes t_a_low in (-2, 2].
#[test]
fn commit_messages_enforces_shapes_and_constant_time_randomness_bound_across_uncompressed_and_compressed()
 {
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
    let reg_b = build_abdlop_parameter_set(AbdlopParameterSetConstructorParamsOverrides {
        regime: Some(AbdlopBindingRegime::CompressingRegimeB),
        modulus_ring: Some(d128_ring.clone()),
        d_cut_bits: Some(2),
        ..Default::default()
    });
    let reg_a = build_abdlop_parameter_set(AbdlopParameterSetConstructorParamsOverrides {
        regime: Some(AbdlopBindingRegime::StatisticallyBindingRegimeA),
        modulus_ring: Some(d128_ring.clone()),
        ..Default::default()
    });
    let matrix_b = build_abdlop_public_matrix(AbdlopPublicMatrixOverrides {
        abdlop: Some(reg_b.clone()),
        ..Default::default()
    });
    let matrix_a = build_abdlop_public_matrix(AbdlopPublicMatrixOverrides {
        abdlop: Some(reg_a.clone()),
        ..Default::default()
    });

    let s1_b = build_seeded_abdlop_witness_vector(build_seeded_abdlop_witness_params(
        SeededAbdlopWitnessParamsOverrides {
            degree: Some(CyclotomicDegree::Subring128),
            polynomial_count: Some(reg_b.ajtai_cols_m1()),
            max_abs_coeff: Some(1),
            ..Default::default()
        },
    ));
    let s2_b = build_seeded_abdlop_witness_vector(build_seeded_abdlop_witness_params(
        SeededAbdlopWitnessParamsOverrides {
            degree: Some(CyclotomicDegree::Subring128),
            polynomial_count: Some(reg_b.randomness_cols_m2()),
            max_abs_coeff: Some(1),
            sample_index: Some(1),
            ..Default::default()
        },
    ));
    let msg_el = build_abdlop_ring_element(AbdlopRingElementConstructorParamsOverrides {
        modulus_ring: Some(d128_ring),
        polynomial: None,
    });
    let m_vec = vec![msg_el];

    let mut bad_s2 = s2_b.clone();
    let mut c1 = bad_s2[1].coefficients().to_vec();
    c1[3] = -5;
    bad_s2[1] = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Subring128),
        coefficients: Some(c1),
    });
    let mut c2 = bad_s2[2].coefficients().to_vec();
    c2[0] = 7;
    bad_s2[2] = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Subring128),
        coefficients: Some(c2),
    });

    let s1_a = build_seeded_abdlop_witness_vector(build_seeded_abdlop_witness_params(
        SeededAbdlopWitnessParamsOverrides {
            degree: Some(CyclotomicDegree::Subring128),
            polynomial_count: Some(reg_a.ajtai_cols_m1()),
            max_abs_coeff: Some(1),
            ..Default::default()
        },
    ));
    let s2_a = build_seeded_abdlop_witness_vector(build_seeded_abdlop_witness_params(
        SeededAbdlopWitnessParamsOverrides {
            degree: Some(CyclotomicDegree::Subring128),
            polynomial_count: Some(reg_a.randomness_cols_m2()),
            max_abs_coeff: Some(1),
            sample_index: Some(2),
            ..Default::default()
        },
    ));

    // Act
    let len_err = engine.commit_messages(
        build_commit_messages_params(CommitMessagesParamsOverrides {
            abdlop: Some(reg_b.clone()),
        }),
        build_commit_messages_payload(
            &matrix_b,
            &s1_b[..1],
            &m_vec,
            &s2_b,
            CommitMessagesPayloadOverrides,
        ),
    );
    let bound_err = engine.commit_messages(
        build_commit_messages_params(CommitMessagesParamsOverrides {
            abdlop: Some(reg_b.clone()),
        }),
        build_commit_messages_payload(
            &matrix_b,
            &s1_b,
            &m_vec,
            &bad_s2,
            CommitMessagesPayloadOverrides,
        ),
    );
    let out_a = engine
        .commit_messages(
            build_commit_messages_params(CommitMessagesParamsOverrides {
                abdlop: Some(reg_a.clone()),
            }),
            build_commit_messages_payload(
                &matrix_a,
                &s1_a,
                &m_vec,
                &s2_a,
                CommitMessagesPayloadOverrides,
            ),
        )
        .expect("uncompressed Regime A commit valid");
    let out_b = engine
        .commit_messages(
            build_commit_messages_params(CommitMessagesParamsOverrides {
                abdlop: Some(reg_b.clone()),
            }),
            build_commit_messages_payload(
                &matrix_b,
                &s1_b,
                &m_vec,
                &s2_b,
                CommitMessagesPayloadOverrides,
            ),
        )
        .expect("compressed Regime B commit valid");

    // Assert
    assert_eq!(
        len_err,
        Err(AbdlopCommitmentError::VectorLengthMismatch {
            expected_length: reg_b.ajtai_cols_m1(),
            actual_length: 1,
        })
    );
    assert_eq!(
        bound_err,
        Err(AbdlopCommitmentError::SecretRandomnessBoundExceeded {
            polynomial_index: 1,
            coefficient_index: 3,
            max_abs_bound: 1,
        })
    );
    assert_eq!(out_a.commitment.t_a_high.len(), reg_a.ajtai_rows_n());
    assert!(
        out_a
            .opening
            .t_a_low()
            .iter()
            .all(|p| p.coefficients().iter().all(|&c| c == 0))
    );
    assert_eq!(out_b.commitment.t_a_high.len(), reg_b.ajtai_rows_n());
    assert!(
        out_b
            .opening
            .t_a_low()
            .iter()
            .all(|p| p.coefficients().iter().all(|&c| c > -2 && c <= 2))
    );
} // commit_messages_enforces_shapes_and_constant_time_randomness_bound_across_uncompressed_and_compressed
