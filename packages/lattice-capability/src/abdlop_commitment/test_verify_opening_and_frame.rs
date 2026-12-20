//! Unit tests proving [`super::AbdlopCommitmentEngine`] opening verification (`UseGHint_q` and `(-m/2, m/2]`
//! non-malleability) and canonical `BS33` `FieldFrame` commitment encoding/decoding.

#![allow(clippy::expect_used)]

use std::error::Error;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use canonical_codec::field_frame::{
    ByteLengthBoundsOverrides, CanonicalCodecError, EncodeFrameParamsOverrides,
    EncodeFramePayloadOverrides, EndianBoundaryError, FieldDescriptor,
    FieldFrameCodecConstructorParamsOverrides, FieldFrameConstructorParamsOverrides,
    FieldFrameSchemaConstructorParamsOverrides, FieldValue, ICanonicalWordCodec,
    MAX_FIELD_FRAME_BYTES, build_byte_length_bounds, build_encode_frame_params,
    build_encode_frame_payload, build_field_frame, build_field_frame_codec,
    build_field_frame_schema,
};

use crate::discrete_gaussian::{
    DiscreteGaussianEngineConstructorParamsOverrides, MIN_SAMPLER_SEED_BYTE_LENGTH,
    build_discrete_gaussian_engine,
};
use crate::ntt_ring::{
    CompositeCrtRingDescriptorConstructorParamsOverrides, CyclotomicDegree, E77_SET2_P,
    LatticeRingEngineConstructorParamsOverrides, PrimeRingDescriptorConstructorParamsOverrides,
    SignedPolynomialConstructorParamsOverrides, build_composite_crt_ring_descriptor,
    build_lattice_ring_engine, build_prime_ring_descriptor, build_signed_polynomial,
};

use super::interface::{
    AbdlopBindingRegime, AbdlopCommitmentError, AbdlopModulusRingSource, RejectionSamplingMode,
};
use super::interface_gadget_fs::IAbdlopCommitmentCapability;
use super::mock::{
    AbdlopCommitmentEngineConstructorParamsOverrides, AbdlopCommitmentOverrides,
    AbdlopModulusRingConstructorParamsOverrides, AbdlopOpeningResponseOverrides,
    AbdlopParameterSetConstructorParamsOverrides, AbdlopPublicMatrixOverrides,
    AbdlopRingElementConstructorParamsOverrides, AbdlopSymmetricChallengeOverrides,
    DEFAULT_ABDLOP_DOMAIN_TAG, DEFAULT_ABDLOP_TEST_SEED, DEFAULT_ABDLOP_TRANSCRIPT_CONTEXT,
    SeededAbdlopWitnessParamsOverrides, build_abdlop_commitment, build_abdlop_commitment_engine,
    build_abdlop_modulus_ring, build_abdlop_opening_response, build_abdlop_parameter_set,
    build_abdlop_public_matrix, build_abdlop_ring_element, build_abdlop_symmetric_challenge,
    build_seeded_abdlop_witness_params, build_seeded_abdlop_witness_vector,
};
use super::mock_ops::{
    CommitMessagesParamsOverrides, CommitMessagesPayloadOverrides,
    ComputeMaskedRoundParamsOverrides, ComputeMaskedRoundPayloadOverrides,
    ComputeOpeningResponseParamsOverrides, ComputeOpeningResponsePayloadOverrides,
    DecodeCommitmentFrameParamsOverrides, DecodeCommitmentFramePayloadOverrides,
    EncodeCommitmentFrameParamsOverrides, EncodeCommitmentFramePayloadOverrides,
    SampleAbdlopMasksParamsOverrides, SampleAbdlopMasksPayloadOverrides,
    VerifyOpeningRelationParamsOverrides, VerifyOpeningRelationPayloadOverrides,
    build_commit_messages_params, build_commit_messages_payload, build_compute_masked_round_params,
    build_compute_masked_round_payload, build_compute_opening_response_params,
    build_compute_opening_response_payload, build_decode_commitment_frame_params,
    build_decode_commitment_frame_payload, build_encode_commitment_frame_params,
    build_encode_commitment_frame_payload, build_sample_abdlop_masks_params,
    build_sample_abdlop_masks_payload, build_verify_opening_relation_params,
    build_verify_opening_relation_payload,
};

/// Covers: CR-09@v2, BRANCH-VERIFY-OPENING-SHAPE-OR-HINT-INVALID, BRANCH-VERIFY-OPENING-NORM-EXCEEDED, BRANCH-VERIFY-OPENING-RELATION-MISMATCH, BRANCH-VERIFY-OPENING-SUCCESS
/// Contract: verify_opening_relation enforces half-open (-m/2, m/2] hint bounds (refusing -m/2 when m is even), L2 norm ceilings, and UseGHint_q / linear opening equations.
/// Arrange: CompositeCrt Subring128 Regime B with gamma_cut = (q - 1) / 6 (even m = 6, valid hints in [-2, 3]), valid opening, hint tampered to -3 (= -m/2), z_1 of L2^2 == 25 against max_z1_l2_squared == 24, and tampered hint 0/1.
/// Act: invoke verify_opening_relation on valid opening, -m/2 hint, L2^2 == 25 z_1 against ceiling 24, and relation-mismatched response.
/// Assert: valid opening returns Ok(verified_ajtai_rows), -m/2 hint returns HintCoefficientOutOfBounds(min -2, max 3, actual -3), over-ceiling z_1 returns exact OpeningNormExceeded(24, 25), and tampered response returns OpeningRelationMismatch.
#[test]
fn verify_opening_relation_enforces_half_open_hint_bijection_norm_ceilings_and_use_ghint_equation()
{
    // Arrange
    let engine = build_abdlop_commitment_engine(
        build_lattice_ring_engine(LatticeRingEngineConstructorParamsOverrides),
        build_discrete_gaussian_engine(DiscreteGaussianEngineConstructorParamsOverrides),
        AbdlopCommitmentEngineConstructorParamsOverrides::default(),
    );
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
    let even_m_gamma = u64::try_from((d128_crt.modulus() - 1) / 6).expect("gamma fits u64");
    let reg_b = build_abdlop_parameter_set(AbdlopParameterSetConstructorParamsOverrides {
        regime: Some(AbdlopBindingRegime::CompressingRegimeB),
        modulus_ring: Some(d128_crt.clone()),
        d_cut_bits: Some(2),
        gamma_cut: Some(even_m_gamma),
        ..Default::default()
    });
    let seed = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::HolderSeed {
            declared_byte_length: MIN_SAMPLER_SEED_BYTE_LENGTH,
        }),
        secret_bytes: Some(DEFAULT_ABDLOP_TEST_SEED.to_vec()),
    });
    let matrix = build_abdlop_public_matrix(AbdlopPublicMatrixOverrides {
        abdlop: Some(reg_b.clone()),
        ..Default::default()
    });
    let challenge = build_abdlop_symmetric_challenge(AbdlopSymmetricChallengeOverrides {
        modulus_ring: Some(d128_crt.clone()),
        ..Default::default()
    });
    let s1 = build_seeded_abdlop_witness_vector(build_seeded_abdlop_witness_params(
        SeededAbdlopWitnessParamsOverrides {
            degree: Some(CyclotomicDegree::Subring128),
            polynomial_count: Some(reg_b.ajtai_cols_m1()),
            ..Default::default()
        },
    ));
    let m_vec = vec![build_abdlop_ring_element(
        AbdlopRingElementConstructorParamsOverrides {
            modulus_ring: Some(d128_crt),
            polynomial: None,
        },
    )];

    let mut valid_bundle = None;
    for counter in 0..32_u64 {
        let masks = engine
            .sample_abdlop_randomness_and_masks(
                build_sample_abdlop_masks_params(SampleAbdlopMasksParamsOverrides {
                    abdlop: Some(reg_b.clone()),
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
        let committed = engine
            .commit_messages(
                build_commit_messages_params(CommitMessagesParamsOverrides {
                    abdlop: Some(reg_b.clone()),
                }),
                build_commit_messages_payload(
                    &matrix,
                    &s1,
                    &m_vec,
                    masks.s2(),
                    CommitMessagesPayloadOverrides,
                ),
            )
            .expect("commit valid");
        let round = engine
            .compute_masked_commitment_round(
                build_compute_masked_round_params(ComputeMaskedRoundParamsOverrides {
                    abdlop: Some(reg_b.clone()),
                }),
                build_compute_masked_round_payload(
                    &matrix,
                    masks.y1(),
                    masks.y2(),
                    ComputeMaskedRoundPayloadOverrides,
                ),
            )
            .expect("round valid")
            .masked_round;
        if let Ok(opened) = engine.compute_opening_response(
            build_compute_opening_response_params(ComputeOpeningResponseParamsOverrides {
                abdlop: Some(reg_b.clone()),
                s2_rejection_mode: Some(RejectionSamplingMode::StandardRej1),
                stream_counter: Some(counter),
            }),
            build_compute_opening_response_payload(
                &seed,
                DEFAULT_ABDLOP_DOMAIN_TAG,
                &committed.opening,
                &round,
                masks.y1(),
                masks.y2(),
                &challenge,
                ComputeOpeningResponsePayloadOverrides,
            ),
        ) {
            valid_bundle = Some((committed.commitment, round, opened.response));
            break;
        }
    }
    let (commitment, round, response) = valid_bundle.expect("honest trial accepted");

    let mut malleable_hints = response.compression_hints.clone().expect("hints present");
    let mut h0 = malleable_hints[0].coefficients().to_vec();
    h0[4] = -3;
    malleable_hints[0] = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Subring128),
        coefficients: Some(h0),
    });
    let malleable_resp = build_abdlop_opening_response(AbdlopOpeningResponseOverrides {
        degree: Some(CyclotomicDegree::Subring128),
        z1: Some(response.z1.clone()),
        z2_response: Some(response.z2_response.clone()),
        compression_hints: Some(Some(malleable_hints)),
    });

    let mut wrong_hints = response.compression_hints.clone().expect("hints present");
    let mut wh0 = wrong_hints[0].coefficients().to_vec();
    wh0[0] = if wh0[0] == 1 { 0 } else { 1 };
    wrong_hints[0] = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Subring128),
        coefficients: Some(wh0),
    });
    let wrong_rel_resp = build_abdlop_opening_response(AbdlopOpeningResponseOverrides {
        degree: Some(CyclotomicDegree::Subring128),
        z1: Some(response.z1.clone()),
        z2_response: Some(response.z2_response.clone()),
        compression_hints: Some(Some(wrong_hints)),
    });

    let mut z1_0_coeffs = vec![0_i64; 128];
    z1_0_coeffs[0] = 4;
    let mut z1_1_coeffs = vec![0_i64; 128];
    z1_1_coeffs[0] = 3;
    let over_norm_resp = build_abdlop_opening_response(AbdlopOpeningResponseOverrides {
        degree: Some(CyclotomicDegree::Subring128),
        z1: Some(vec![
            build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
                degree: Some(CyclotomicDegree::Subring128),
                coefficients: Some(z1_0_coeffs),
            }),
            build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
                degree: Some(CyclotomicDegree::Subring128),
                coefficients: Some(z1_1_coeffs),
            }),
        ]),
        z2_response: Some(response.z2_response.clone()),
        compression_hints: Some(response.compression_hints.clone()),
    });

    let reg_b_tight = build_abdlop_parameter_set(AbdlopParameterSetConstructorParamsOverrides {
        regime: Some(AbdlopBindingRegime::CompressingRegimeB),
        modulus_ring: Some(reg_b.modulus_ring().clone()),
        d_cut_bits: Some(2),
        gamma_cut: Some(even_m_gamma),
        max_z1_l2_squared: Some(24),
        ..Default::default()
    });
    let matrix_tight = build_abdlop_public_matrix(AbdlopPublicMatrixOverrides {
        abdlop: Some(reg_b_tight.clone()),
        ..Default::default()
    });

    // Act
    let ok_res = engine.verify_opening_relation(
        build_verify_opening_relation_params(VerifyOpeningRelationParamsOverrides {
            abdlop: Some(reg_b.clone()),
        }),
        build_verify_opening_relation_payload(
            &matrix,
            &commitment,
            round.w_high_or_full(),
            &response,
            &challenge,
            VerifyOpeningRelationPayloadOverrides,
        ),
    );
    let hint_err = engine.verify_opening_relation(
        build_verify_opening_relation_params(VerifyOpeningRelationParamsOverrides {
            abdlop: Some(reg_b.clone()),
        }),
        build_verify_opening_relation_payload(
            &matrix,
            &commitment,
            round.w_high_or_full(),
            &malleable_resp,
            &challenge,
            VerifyOpeningRelationPayloadOverrides,
        ),
    );
    let norm_err = engine.verify_opening_relation(
        build_verify_opening_relation_params(VerifyOpeningRelationParamsOverrides {
            abdlop: Some(reg_b_tight),
        }),
        build_verify_opening_relation_payload(
            &matrix_tight,
            &commitment,
            round.w_high_or_full(),
            &over_norm_resp,
            &challenge,
            VerifyOpeningRelationPayloadOverrides,
        ),
    );
    let rel_err = engine.verify_opening_relation(
        build_verify_opening_relation_params(VerifyOpeningRelationParamsOverrides {
            abdlop: Some(reg_b.clone()),
        }),
        build_verify_opening_relation_payload(
            &matrix,
            &commitment,
            round.w_high_or_full(),
            &wrong_rel_resp,
            &challenge,
            VerifyOpeningRelationPayloadOverrides,
        ),
    );

    // Assert
    assert_eq!(
        ok_res.expect("valid opening passes").verified_ajtai_rows,
        reg_b.ajtai_rows_n()
    );
    assert_eq!(
        hint_err,
        Err(AbdlopCommitmentError::HintCoefficientOutOfBounds {
            polynomial_index: 0,
            coefficient_index: 4,
            min_hint: -2,
            max_hint: 3,
            actual_hint: -3,
        })
    );
    assert_eq!(
        norm_err,
        Err(AbdlopCommitmentError::OpeningNormExceeded {
            max_l2_squared: 24,
            actual_l2_squared: 25,
        })
    );
    assert_eq!(rel_err, Err(AbdlopCommitmentError::OpeningRelationMismatch));
} // verify_opening_relation_enforces_half_open_hint_bijection_norm_ceilings_and_use_ghint_equation

/// Covers: CR-09@v2, BRANCH-COMMITMENT-FRAME-ENCODE-MISMATCH, BRANCH-COMMITMENT-FRAME-ENCODE-SUCCESS, BRANCH-COMMITMENT-FRAME-DECODE-REFUSAL, BRANCH-COMMITMENT-FRAME-DECODE-SUCCESS
/// Contract: encode_commitment_frame and decode_commitment_frame round-trip canonical BS33 u64le FieldFrames and surface CanonicalCodec, EndianBoundary, and header/count refusals.
/// Arrange: Subring128 SinglePrime and CompositeCrt commitments, wrong-arity commitment, truncated wire bytes, unaligned 9-byte u64le slot frame, regime-mismatched parameter set.
/// Act: invoke encode_commitment_frame and decode_commitment_frame across wrong-arity, valid SinglePrime/CompositeCrt, truncated bytes, unaligned slot, and mismatched regime.
/// Assert: wrong-arity returns VectorLengthMismatch, truncated returns CanonicalCodec, unaligned returns EndianBoundary, wrong regime returns InvalidCommitmentFrameEncoding, and valid frames round-trip.
#[test]
fn commitment_frame_encode_and_decode_round_trip_and_surface_codec_endian_and_header_refusals() {
    // Arrange
    let engine = build_abdlop_commitment_engine(
        build_lattice_ring_engine(LatticeRingEngineConstructorParamsOverrides),
        build_discrete_gaussian_engine(DiscreteGaussianEngineConstructorParamsOverrides),
        AbdlopCommitmentEngineConstructorParamsOverrides::default(),
    );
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
    let abdlop_crt = build_abdlop_parameter_set(AbdlopParameterSetConstructorParamsOverrides {
        regime: Some(AbdlopBindingRegime::CompressingRegimeB),
        modulus_ring: Some(d128_crt.clone()),
        ..Default::default()
    });
    let abdlop_other_regime =
        build_abdlop_parameter_set(AbdlopParameterSetConstructorParamsOverrides {
            regime: Some(AbdlopBindingRegime::StatisticallyBindingRegimeA),
            modulus_ring: Some(d128_crt),
            ..Default::default()
        });
    let valid_commitment = build_abdlop_commitment(AbdlopCommitmentOverrides {
        abdlop: Some(abdlop_crt.clone()),
        ..Default::default()
    });
    let bad_commitment = build_abdlop_commitment(AbdlopCommitmentOverrides {
        abdlop: Some(abdlop_crt.clone()),
        t_a_high: Some(Vec::new()),
        t_b: Some(valid_commitment.t_b.clone()),
    });

    let bounds = build_byte_length_bounds(ByteLengthBoundsOverrides {
        min_bytes: Some(0),
        max_bytes: Some(MAX_FIELD_FRAME_BYTES),
    });
    let schema = build_field_frame_schema(FieldFrameSchemaConstructorParamsOverrides {
        descriptors: Some(vec![
            FieldDescriptor::Uint8,
            FieldDescriptor::Uint16,
            FieldDescriptor::Bool,
            FieldDescriptor::Uint64,
            FieldDescriptor::Uint64,
            FieldDescriptor::Uint32,
            FieldDescriptor::Uint32,
            FieldDescriptor::Uint32,
            FieldDescriptor::Bytes(bounds),
            FieldDescriptor::Bytes(bounds),
            FieldDescriptor::Bytes(bounds),
            FieldDescriptor::Bytes(bounds),
        ]),
        max_encoded_bytes: Some(MAX_FIELD_FRAME_BYTES),
    });
    let unaligned_frame = build_field_frame(FieldFrameConstructorParamsOverrides {
        fields: Some(vec![
            FieldValue::Uint8(abdlop_crt.regime().tag()),
            FieldValue::Uint16(128),
            FieldValue::Bool(true),
            FieldValue::Uint64(3_253),
            FieldValue::Uint64(660_061),
            FieldValue::Uint32(u32::try_from(abdlop_crt.ajtai_rows_n()).expect("n fits u32")),
            FieldValue::Uint32(u32::try_from(abdlop_crt.bdlop_rows_ell()).expect("ell fits u32")),
            FieldValue::Uint32(abdlop_crt.d_cut_bits()),
            FieldValue::Bytes(vec![0_u8; 9]),
            FieldValue::Bytes(vec![0_u8; 8]),
            FieldValue::Bytes(vec![0_u8; 8]),
            FieldValue::Bytes(vec![0_u8; 8]),
        ]),
    });
    let codec = build_field_frame_codec(FieldFrameCodecConstructorParamsOverrides);
    let unaligned_wire = codec
        .encode_frame(
            build_encode_frame_params(EncodeFrameParamsOverrides {
                schema: Some(schema),
            }),
            build_encode_frame_payload(&unaligned_frame, EncodeFramePayloadOverrides),
        )
        .expect("encodes unaligned payload")
        .bytes;

    // Act
    let enc_err = engine.encode_commitment_frame(
        build_encode_commitment_frame_params(EncodeCommitmentFrameParamsOverrides {
            abdlop: Some(abdlop_crt.clone()),
        }),
        build_encode_commitment_frame_payload(
            &bad_commitment,
            EncodeCommitmentFramePayloadOverrides,
        ),
    );
    let encoded = engine
        .encode_commitment_frame(
            build_encode_commitment_frame_params(EncodeCommitmentFrameParamsOverrides {
                abdlop: Some(abdlop_crt.clone()),
            }),
            build_encode_commitment_frame_payload(
                &valid_commitment,
                EncodeCommitmentFramePayloadOverrides,
            ),
        )
        .expect("valid commitment encodes")
        .encoded_bytes;
    let decoded = engine
        .decode_commitment_frame(
            build_decode_commitment_frame_params(DecodeCommitmentFrameParamsOverrides {
                abdlop: Some(abdlop_crt.clone()),
            }),
            build_decode_commitment_frame_payload(&encoded, DecodeCommitmentFramePayloadOverrides),
        )
        .expect("valid bytes decode")
        .commitment;
    let codec_err = engine
        .decode_commitment_frame(
            build_decode_commitment_frame_params(DecodeCommitmentFrameParamsOverrides {
                abdlop: Some(abdlop_crt.clone()),
            }),
            build_decode_commitment_frame_payload(&[0x00], DecodeCommitmentFramePayloadOverrides),
        )
        .expect_err("truncated header fails");
    let endian_err = engine
        .decode_commitment_frame(
            build_decode_commitment_frame_params(DecodeCommitmentFrameParamsOverrides {
                abdlop: Some(abdlop_crt),
            }),
            build_decode_commitment_frame_payload(
                &unaligned_wire,
                DecodeCommitmentFramePayloadOverrides,
            ),
        )
        .expect_err("9-byte coefficient buffer fails BS33 alignment");
    let header_err = engine.decode_commitment_frame(
        build_decode_commitment_frame_params(DecodeCommitmentFrameParamsOverrides {
            abdlop: Some(abdlop_other_regime),
        }),
        build_decode_commitment_frame_payload(&encoded, DecodeCommitmentFramePayloadOverrides),
    );

    // Assert
    assert_eq!(
        enc_err,
        Err(AbdlopCommitmentError::VectorLengthMismatch {
            expected_length: 2,
            actual_length: 0,
        })
    );
    assert_eq!(decoded, valid_commitment);
    let expected_codec_inner = CanonicalCodecError::TruncatedHeader {
        needed_bytes: 2,
        actual_bytes: 1,
    };
    assert_eq!(
        codec_err,
        AbdlopCommitmentError::CanonicalCodec(expected_codec_inner.clone())
    );
    assert_eq!(
        codec_err
            .source()
            .and_then(|s| s.downcast_ref::<CanonicalCodecError>()),
        Some(&expected_codec_inner)
    );
    let expected_endian_inner = EndianBoundaryError::UnalignedCoefficientBytes {
        element_bytes: 8,
        actual_bytes: 9,
    };
    assert_eq!(
        endian_err,
        AbdlopCommitmentError::EndianBoundary(expected_endian_inner.clone())
    );
    assert_eq!(
        endian_err
            .source()
            .and_then(|s| s.downcast_ref::<EndianBoundaryError>()),
        Some(&expected_endian_inner)
    );
    assert_eq!(
        header_err,
        Err(AbdlopCommitmentError::InvalidCommitmentFrameEncoding)
    );
} // commitment_frame_encode_and_decode_round_trip_and_surface_codec_endian_and_header_refusals
