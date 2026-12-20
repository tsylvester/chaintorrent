//! Unit tests proving `E81` `I_ν`-omitted stream masking, single-use wrap-seed masking and pre-effect move recovery,
//! `MlweSingleUseMaskError` inspection/recovery, ciphertext wire decoding, and constant-time `1`-step unmasking.

#![allow(clippy::expect_used)]

use std::error::Error;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseFormDescriptor, SingleUseMaterial, SingleUsePayloadKind,
    SingleUseWrapperConstructorParamsOverrides, build_public_single_use_wrapper,
    build_single_use_wrapper,
};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::envelope_and_pop_forms::EnvelopeAlgebraIdentifier;

use crate::discrete_gaussian::{CBD2_ABS_BOUND, MIN_SAMPLER_SEED_BYTE_LENGTH};
use crate::ntt_ring::{
    CyclotomicDegree, ILatticeRingCapability, LatticeRingEngineConstructorParamsOverrides,
    PackBitPackedPolynomialParamsOverrides, PackBitPackedPolynomialPayloadOverrides,
    RingPolynomialConstructorParamsOverrides, SignedPolynomialConstructorParamsOverrides,
    build_lattice_ring_engine, build_pack_bit_packed_polynomial_params,
    build_pack_bit_packed_polynomial_payload, build_ring_polynomial, build_signed_polynomial,
};

use super::interface::{
    MlweEnvelopeParameterSet, MlweEnvelopePopError, MlwePackedComponent, MlweParameterPreset,
};
use super::interface_envelope_ops::IMlweEnvelopePopCapability;
use super::mock::{
    DEFAULT_MLWE_TEST_SEED, DEFAULT_MLWE_TRANSCRIPT_CONTEXT,
    MlweEnvelopeCiphertextConstructorParamsOverrides,
    MlweSingleUseMaskErrorConstructorParamsOverrides, SeededMlweEnvelopeFixtureParamsOverrides,
    build_default_mlwe_envelope_pop_engine, build_mlwe_envelope_ciphertext,
    build_mlwe_single_use_mask_error, build_seeded_mlwe_envelope_fixture,
    build_seeded_mlwe_envelope_fixture_params,
};
use super::mock_envelope_ops::{
    DecodeEnvelopeCiphertextParamsOverrides, DecodeEnvelopeCiphertextPayloadOverrides,
    MaskCredentialSingleUseParamsOverrides, MaskCredentialSingleUsePayloadOverrides,
    MaskCredentialStreamParamsOverrides, MaskCredentialStreamPayloadOverrides,
    UnmaskCredentialStreamParamsOverrides, UnmaskCredentialStreamPayloadOverrides,
    build_decode_envelope_ciphertext_params, build_decode_envelope_ciphertext_payload,
    build_mask_credential_single_use_params, build_mask_credential_single_use_payload,
    build_mask_credential_stream_params, build_mask_credential_stream_payload,
    build_unmask_credential_stream_params, build_unmask_credential_stream_payload,
};

/// Covers: CR-04@v2, BRANCH-MASK-STREAM-MISMATCH-OR-BOUND-EXCEEDED, BRANCH-MASK-STREAM-SUCCESS
/// Contract: mask_credential_stream refuses parameter/seed mismatches, wrong vector lengths, out-of-bounds or zero e_rest, and masks valid credential tails cleanly.
/// Arrange: Cat3 seeded fixture, Cat5 parameter set, short e_rest vector, out-of-bounds coefficient payload_abs_bound + 1, all-zero e_rest, and valid e_rest.
/// Act: invoke mask_credential_stream across all 4 invalid variations and on the valid Cat3 fixture.
/// Assert: invalid calls return ParameterSetMismatch, VectorLengthMismatch, PayloadCoefficientOutOfBounds, and DegenerateZeroCredentialPayload; valid call emits exact byte widths.
#[test]
fn mask_credential_stream_refuses_mismatches_and_bound_violations_and_masks_valid_stream() {
    // Arrange
    let fixture = build_seeded_mlwe_envelope_fixture(build_seeded_mlwe_envelope_fixture_params(
        SeededMlweEnvelopeFixtureParamsOverrides::default(),
    ));
    let cat5 = MlweEnvelopeParameterSet::from_preset(MlweParameterPreset::Cat5SubgaussianFo)
        .expect("Cat5 preset valid");
    let engine = build_default_mlwe_envelope_pop_engine();

    let mut bad_coeffs = vec![0_i64; 256];
    bad_coeffs[3] = i64::try_from(fixture.parameters.payload_abs_bound() + 1).expect("fits i64");
    let bad_poly = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Primary256),
        coefficients: Some(bad_coeffs),
    });
    let mut oob_e_rest = fixture.e_rest_polynomials.clone();
    oob_e_rest[1] = bad_poly;

    let zero_poly = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Primary256),
        coefficients: Some(vec![0_i64; 256]),
    });
    let zero_e_rest = vec![zero_poly; fixture.parameters.e_rest_len()];

    // Act
    let param_mismatch = engine.mask_credential_stream(
        build_mask_credential_stream_params(MaskCredentialStreamParamsOverrides {
            parameters: Some(cat5),
        }),
        build_mask_credential_stream_payload(
            &fixture.public_key,
            &fixture.public_matrix,
            &fixture.stream_matrix,
            &fixture.wrap_coins,
            &fixture.e_rest_polynomials,
            MaskCredentialStreamPayloadOverrides,
        ),
    );
    let len_mismatch = engine.mask_credential_stream(
        build_mask_credential_stream_params(MaskCredentialStreamParamsOverrides {
            parameters: Some(fixture.parameters.clone()),
        }),
        build_mask_credential_stream_payload(
            &fixture.public_key,
            &fixture.public_matrix,
            &fixture.stream_matrix,
            &fixture.wrap_coins,
            &fixture.e_rest_polynomials[..2],
            MaskCredentialStreamPayloadOverrides,
        ),
    );
    let oob_res = engine.mask_credential_stream(
        build_mask_credential_stream_params(MaskCredentialStreamParamsOverrides {
            parameters: Some(fixture.parameters.clone()),
        }),
        build_mask_credential_stream_payload(
            &fixture.public_key,
            &fixture.public_matrix,
            &fixture.stream_matrix,
            &fixture.wrap_coins,
            &oob_e_rest,
            MaskCredentialStreamPayloadOverrides,
        ),
    );
    let zero_res = engine.mask_credential_stream(
        build_mask_credential_stream_params(MaskCredentialStreamParamsOverrides {
            parameters: Some(fixture.parameters.clone()),
        }),
        build_mask_credential_stream_payload(
            &fixture.public_key,
            &fixture.public_matrix,
            &fixture.stream_matrix,
            &fixture.wrap_coins,
            &zero_e_rest,
            MaskCredentialStreamPayloadOverrides,
        ),
    );
    let valid_ct = engine
        .mask_credential_stream(
            build_mask_credential_stream_params(MaskCredentialStreamParamsOverrides {
                parameters: Some(fixture.parameters.clone()),
            }),
            build_mask_credential_stream_payload(
                &fixture.public_key,
                &fixture.public_matrix,
                &fixture.stream_matrix,
                &fixture.wrap_coins,
                &fixture.e_rest_polynomials,
                MaskCredentialStreamPayloadOverrides,
            ),
        )
        .expect("valid stream masking succeeds")
        .ciphertext;

    // Assert
    assert_eq!(
        param_mismatch,
        Err(MlweEnvelopePopError::ParameterSetMismatch)
    );
    assert_eq!(
        len_mismatch,
        Err(MlweEnvelopePopError::VectorLengthMismatch {
            expected_length: fixture.parameters.e_rest_len(),
            actual_length: 2,
        })
    );
    assert_eq!(
        oob_res,
        Err(MlweEnvelopePopError::PayloadCoefficientOutOfBounds {
            polynomial_index: 1,
            coefficient_index: 3,
            max_payload_abs_bound: fixture.parameters.payload_abs_bound(),
        })
    );
    assert_eq!(
        zero_res,
        Err(MlweEnvelopePopError::DegenerateZeroCredentialPayload)
    );
    assert_eq!(
        valid_ct.kem_ciphertext_ct_kem().len(),
        fixture.parameters.ct_kem_packed_bytes()
    );
    assert_eq!(
        valid_ct.payload_stream_ct_pay().len(),
        fixture.parameters.ct_pay_packed_bytes()
    );
} // mask_credential_stream_refuses_mismatches_and_bound_violations_and_masks_valid_stream

/// Covers: CR-04@v2, BRANCH-MASK-SINGLE-USE-PRE-COMMIT-RECOVERY, BRANCH-MASK-SINGLE-USE-SUCCESS, BRANCH-SINGLE-USE-MASK-ERROR-RECOVERY-AND-SOURCE
/// Contract: mask_credential_from_single_use_seed returns unconsumed SingleUseWrapper on pre-commit refusal (with Error::source returning Some(reason)) and commits once on success.
/// Arrange: Cat3 seeded fixture, incompatible C12MpCat5Asset form, PublicUnscoped SingleUseWrapper, and valid AssetScoped 32-byte secret SingleUseWrapper.
/// Act: invoke mask_credential_from_single_use_seed with incompatible credential form, recover unconsumed wrapper via into_unconsumed, retry with valid args, and inspect public-seed refusal.
/// Assert: incompatible form refuses preserving unconsumed seed for successful retry under OutputEmission; public seed refuses with SingleUseSeedNotSecret and source() matching reason().
#[test]
fn mask_credential_from_single_use_seed_recovers_unconsumed_wrapper_and_commits_on_success() {
    // Arrange
    let fixture = build_seeded_mlwe_envelope_fixture(build_seeded_mlwe_envelope_fixture_params(
        SeededMlweEnvelopeFixtureParamsOverrides::default(),
    ));
    let engine = build_default_mlwe_envelope_pop_engine();
    let secret_form = SecretFormDescriptor::EntropyDraw {
        declared_byte_length: MIN_SAMPLER_SEED_BYTE_LENGTH,
    };
    let su_seed = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(SingleUseFormDescriptor::AssetScoped { secret_form }),
        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(secret_form),
                secret_bytes: Some(DEFAULT_MLWE_TEST_SEED.to_vec()),
            },
        ))),
    });
    let expected_su_seed = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(SingleUseFormDescriptor::AssetScoped { secret_form }),
        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(secret_form),
                secret_bytes: Some(DEFAULT_MLWE_TEST_SEED.to_vec()),
            },
        ))),
    });
    let public_su =
        build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides::default());
    let expected_public_su =
        build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides::default());
    let expected_public_err = build_mlwe_single_use_mask_error(
        build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides::default()),
        MlweSingleUseMaskErrorConstructorParamsOverrides {
            reason: Some(MlweEnvelopePopError::SingleUseSeedNotSecret {
                actual_payload_kind: SingleUsePayloadKind::Public,
            }),
        },
    );

    // Act
    let incompatible_err = engine
        .mask_credential_from_single_use_seed(
            build_mask_credential_single_use_params(MaskCredentialSingleUseParamsOverrides {
                parameters: Some(fixture.parameters.clone()),
                envelope_algebra: Some(EnvelopeAlgebraIdentifier::ModuleLweCat3),
                credential_form: Some(CredentialForm::C12MpCat5Asset),
            }),
            build_mask_credential_single_use_payload(
                &fixture.public_key,
                &fixture.credential_e_rest,
                su_seed,
                DEFAULT_MLWE_TRANSCRIPT_CONTEXT,
                MaskCredentialSingleUsePayloadOverrides::default(),
            ),
        )
        .expect_err("Cat3 algebra refuses Cat5 credential form");
    let incompatible_reason = incompatible_err.reason().clone();
    let source_downcast = incompatible_err
        .source()
        .and_then(|s| s.downcast_ref::<MlweEnvelopePopError>())
        .cloned();
    let recovered_seed = incompatible_err.into_unconsumed();
    let recovered_matches_original = recovered_seed == expected_su_seed;

    let succeeded = engine
        .mask_credential_from_single_use_seed(
            build_mask_credential_single_use_params(MaskCredentialSingleUseParamsOverrides {
                parameters: Some(fixture.parameters.clone()),
                envelope_algebra: Some(EnvelopeAlgebraIdentifier::ModuleLweCat3),
                credential_form: Some(CredentialForm::C12MpCat3Asset),
            }),
            build_mask_credential_single_use_payload(
                &fixture.public_key,
                &fixture.credential_e_rest,
                recovered_seed,
                DEFAULT_MLWE_TRANSCRIPT_CONTEXT,
                MaskCredentialSingleUsePayloadOverrides::default(),
            ),
        )
        .expect("recovered single-use seed masks and commits cleanly");

    let public_err = engine
        .mask_credential_from_single_use_seed(
            build_mask_credential_single_use_params(MaskCredentialSingleUseParamsOverrides {
                parameters: Some(fixture.parameters),
                envelope_algebra: Some(EnvelopeAlgebraIdentifier::ModuleLweCat3),
                credential_form: Some(CredentialForm::C12MpCat3Asset),
            }),
            build_mask_credential_single_use_payload(
                &fixture.public_key,
                &fixture.credential_e_rest,
                public_su,
                DEFAULT_MLWE_TRANSCRIPT_CONTEXT,
                MaskCredentialSingleUsePayloadOverrides::default(),
            ),
        )
        .expect_err("public single-use wrapper refused as wrap seed");
    let public_err_matches_whole = public_err == expected_public_err;
    let recovered_public_su = public_err.into_unconsumed();

    // Assert
    assert_eq!(
        incompatible_reason,
        MlweEnvelopePopError::IncompatibleCredentialForm {
            envelope_algebra: EnvelopeAlgebraIdentifier::ModuleLweCat3,
            credential_form: CredentialForm::C12MpCat5Asset,
        }
    );
    assert_eq!(source_downcast, Some(incompatible_reason));
    assert!(recovered_matches_original);
    assert_eq!(
        succeeded.seed_commit_receipt.commit_mode,
        SingleUseCommitMode::OutputEmission
    );
    assert!(public_err_matches_whole);
    assert_eq!(recovered_public_su, expected_public_su);
} // mask_credential_from_single_use_seed_recovers_unconsumed_wrapper_and_commits_on_success

/// Covers: CR-04@v2, BRANCH-DECODE-CIPHERTEXT-REFUSAL, BRANCH-DECODE-CIPHERTEXT-SUCCESS, BRANCH-UNMASK-PARAMETER-MISMATCH, BRANCH-UNMASK-KEM-NOISE-OUT-OF-BOUNDS, BRANCH-UNMASK-STREAM-OR-PAYLOAD-OUT-OF-BOUNDS, BRANCH-UNMASK-SUCCESS
/// Contract: decode_envelope_ciphertext and unmask_credential_stream refuse malformed/zero ciphertexts, parameter mismatches, KEM noise violations, and stream noise violations, and unmask valid streams bit-for-bit.
/// Arrange: Cat3 seeded fixture, Cat5 parameter set, tampered v_kem at indices 5 and 19 (+3 * max_kem_noise mod p), tampered ct_pay[2] at indices 7 and 23 (shifting stream residual outside [-2, 2]), and valid ciphertext.
/// Act: decode truncated/all-zero/valid ciphertexts and unmask under parameter mismatch, tampered v_kem (KEM noise), tampered ct_pay[2] (stream noise), and matching inputs.
/// Assert: refusals return exact PackedByteLengthMismatch, DegenerateZeroCiphertext, ParameterSetMismatch, KemDecryptionNoiseOutOfBounds at lowest index 5, and StreamNoiseOutOfBounds at lowest (2, 7); valid unmask recovers e_rest.
#[test]
fn decode_ciphertext_and_unmask_stream_enforce_noise_boxes_and_recover_exact_credential() {
    // Arrange
    let fixture = build_seeded_mlwe_envelope_fixture(build_seeded_mlwe_envelope_fixture_params(
        SeededMlweEnvelopeFixtureParamsOverrides::default(),
    ));
    let cat5 = MlweEnvelopeParameterSet::from_preset(MlweParameterPreset::Cat5SubgaussianFo)
        .expect("Cat5 preset valid");
    let engine = build_default_mlwe_envelope_pop_engine();
    let ring_engine = build_lattice_ring_engine(LatticeRingEngineConstructorParamsOverrides);

    let zero_kem = vec![0_u8; fixture.parameters.ct_kem_packed_bytes()];
    let p = fixture.parameters.payload_ring().modulus();
    let pack_params =
        build_pack_bit_packed_polynomial_params(PackBitPackedPolynomialParamsOverrides {
            ring: Some(fixture.parameters.payload_ring().clone()),
            bit_width: Some(fixture.parameters.payload_ring().modulus_bits()),
        });

    let kem_shift = fixture.parameters.max_kem_noise().saturating_mul(3);
    let mut tampered_v_coeffs = fixture.ciphertext.v_kem().coefficients().to_vec();
    tampered_v_coeffs[5] = tampered_v_coeffs[5]
        .saturating_add(kem_shift)
        .checked_rem(p)
        .expect("modulus p is nonzero");
    tampered_v_coeffs[19] = tampered_v_coeffs[19]
        .saturating_add(kem_shift)
        .checked_rem(p)
        .expect("modulus p is nonzero");
    let tampered_v_kem = build_ring_polynomial(RingPolynomialConstructorParamsOverrides {
        ring: Some(fixture.parameters.payload_ring().clone()),
        coefficients: Some(tampered_v_coeffs),
    });
    let mut tampered_kem_bytes = Vec::with_capacity(fixture.parameters.ct_kem_packed_bytes());
    for poly in fixture
        .ciphertext
        .u_kem()
        .iter()
        .chain(std::iter::once(&tampered_v_kem))
    {
        let chunk = ring_engine
            .pack_bit_packed_polynomial(
                pack_params.clone(),
                build_pack_bit_packed_polynomial_payload(
                    poly,
                    PackBitPackedPolynomialPayloadOverrides,
                ),
            )
            .expect("tampered kem poly packs")
            .bytes;
        tampered_kem_bytes.extend_from_slice(&chunk);
    }
    let tampered_kem_ct =
        build_mlwe_envelope_ciphertext(MlweEnvelopeCiphertextConstructorParamsOverrides {
            parameters: Some(fixture.parameters.clone()),
            u_kem: Some(fixture.ciphertext.u_kem().to_vec()),
            v_kem: Some(tampered_v_kem),
            ct_pay_polynomials: Some(fixture.ciphertext.ct_pay_polynomials().to_vec()),
            kem_ciphertext_ct_kem: Some(tampered_kem_bytes),
            payload_stream_ct_pay: Some(fixture.ciphertext.payload_stream_ct_pay().to_vec()),
        });

    let mut tampered_ct_pay_polys = fixture.ciphertext.ct_pay_polynomials().to_vec();
    let shift_7: u64 = if fixture.wrap_coins.e_str()[2].coefficients()[7] < 0 {
        5
    } else {
        3
    };
    let shift_23: u64 = if fixture.wrap_coins.e_str()[2].coefficients()[23] < 0 {
        5
    } else {
        3
    };
    let mut c2 = tampered_ct_pay_polys[2].coefficients().to_vec();
    c2[7] = c2[7]
        .saturating_add(shift_7)
        .checked_rem(p)
        .expect("modulus p is nonzero");
    c2[23] = c2[23]
        .saturating_add(shift_23)
        .checked_rem(p)
        .expect("modulus p is nonzero");
    tampered_ct_pay_polys[2] = build_ring_polynomial(RingPolynomialConstructorParamsOverrides {
        ring: Some(fixture.parameters.payload_ring().clone()),
        coefficients: Some(c2),
    });
    let mut tampered_pay_bytes = Vec::with_capacity(fixture.parameters.ct_pay_packed_bytes());
    for poly in &tampered_ct_pay_polys {
        let chunk = ring_engine
            .pack_bit_packed_polynomial(
                pack_params.clone(),
                build_pack_bit_packed_polynomial_payload(
                    poly,
                    PackBitPackedPolynomialPayloadOverrides,
                ),
            )
            .expect("tampered poly packs")
            .bytes;
        tampered_pay_bytes.extend_from_slice(&chunk);
    }
    let tampered_pay_ct =
        build_mlwe_envelope_ciphertext(MlweEnvelopeCiphertextConstructorParamsOverrides {
            parameters: Some(fixture.parameters.clone()),
            u_kem: Some(fixture.ciphertext.u_kem().to_vec()),
            v_kem: Some(fixture.ciphertext.v_kem().clone()),
            ct_pay_polynomials: Some(tampered_ct_pay_polys),
            kem_ciphertext_ct_kem: Some(fixture.ciphertext.kem_ciphertext_ct_kem().to_vec()),
            payload_stream_ct_pay: Some(tampered_pay_bytes),
        });

    // Act
    let decode_short = engine.decode_envelope_ciphertext(
        build_decode_envelope_ciphertext_params(DecodeEnvelopeCiphertextParamsOverrides {
            parameters: Some(fixture.parameters.clone()),
        }),
        build_decode_envelope_ciphertext_payload(
            &[1_u8; 16],
            fixture.ciphertext.payload_stream_ct_pay(),
            DecodeEnvelopeCiphertextPayloadOverrides,
        ),
    );
    let decode_zero = engine.decode_envelope_ciphertext(
        build_decode_envelope_ciphertext_params(DecodeEnvelopeCiphertextParamsOverrides {
            parameters: Some(fixture.parameters.clone()),
        }),
        build_decode_envelope_ciphertext_payload(
            &zero_kem,
            fixture.ciphertext.payload_stream_ct_pay(),
            DecodeEnvelopeCiphertextPayloadOverrides,
        ),
    );
    let decoded_ct = engine
        .decode_envelope_ciphertext(
            build_decode_envelope_ciphertext_params(DecodeEnvelopeCiphertextParamsOverrides {
                parameters: Some(fixture.parameters.clone()),
            }),
            build_decode_envelope_ciphertext_payload(
                fixture.ciphertext.kem_ciphertext_ct_kem(),
                fixture.ciphertext.payload_stream_ct_pay(),
                DecodeEnvelopeCiphertextPayloadOverrides,
            ),
        )
        .expect("valid ciphertext decodes")
        .ciphertext;

    let unmask_param_err = engine.unmask_credential_stream(
        build_unmask_credential_stream_params(UnmaskCredentialStreamParamsOverrides {
            parameters: Some(cat5),
        }),
        build_unmask_credential_stream_payload(
            &fixture.secret_key,
            &fixture.stream_matrix,
            &decoded_ct,
            UnmaskCredentialStreamPayloadOverrides,
        ),
    );
    let unmask_kem_err = engine.unmask_credential_stream(
        build_unmask_credential_stream_params(UnmaskCredentialStreamParamsOverrides {
            parameters: Some(fixture.parameters.clone()),
        }),
        build_unmask_credential_stream_payload(
            &fixture.secret_key,
            &fixture.stream_matrix,
            &tampered_kem_ct,
            UnmaskCredentialStreamPayloadOverrides,
        ),
    );
    let unmask_stream_err = engine.unmask_credential_stream(
        build_unmask_credential_stream_params(UnmaskCredentialStreamParamsOverrides {
            parameters: Some(fixture.parameters.clone()),
        }),
        build_unmask_credential_stream_payload(
            &fixture.secret_key,
            &fixture.stream_matrix,
            &tampered_pay_ct,
            UnmaskCredentialStreamPayloadOverrides,
        ),
    );
    let unmasked = engine
        .unmask_credential_stream(
            build_unmask_credential_stream_params(UnmaskCredentialStreamParamsOverrides {
                parameters: Some(fixture.parameters.clone()),
            }),
            build_unmask_credential_stream_payload(
                &fixture.secret_key,
                &fixture.stream_matrix,
                &decoded_ct,
                UnmaskCredentialStreamPayloadOverrides,
            ),
        )
        .expect("valid ciphertext unmasks cleanly")
        .credential;

    // Assert
    assert_eq!(
        decode_short,
        Err(MlweEnvelopePopError::PackedByteLengthMismatch {
            component: MlwePackedComponent::KemCiphertextCtKem,
            expected_bytes: fixture.parameters.ct_kem_packed_bytes(),
            actual_bytes: 16,
        })
    );
    assert_eq!(
        decode_zero,
        Err(MlweEnvelopePopError::DegenerateZeroCiphertext)
    );
    assert_eq!(
        unmask_param_err,
        Err(MlweEnvelopePopError::ParameterSetMismatch)
    );
    assert_eq!(
        unmask_kem_err,
        Err(MlweEnvelopePopError::KemDecryptionNoiseOutOfBounds {
            coefficient_index: 5,
            max_kem_noise: fixture.parameters.max_kem_noise(),
        })
    );
    assert_eq!(
        unmask_stream_err,
        Err(MlweEnvelopePopError::StreamNoiseOutOfBounds {
            polynomial_index: 2,
            coefficient_index: 7,
            max_stream_noise: CBD2_ABS_BOUND,
        })
    );
    assert_eq!(
        unmasked.e_rest_polynomials(),
        fixture.e_rest_polynomials.as_slice()
    );
} // decode_ciphertext_and_unmask_stream_enforce_noise_boxes_and_recover_exact_credential
