//! Unit tests proving `0x09` `ctMlwePopVerify` `T1` short-key proof-of-possession verification branches across
//! category/wire refusals, `E84` QROM challenge replay refusals, `ABDLOP` range/trace/opening refusals, quadratic
//! norm and `R_p` linear key-relation refusals, and valid verification for [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use protocol_products::envelope_and_pop_forms::EnvelopeAlgebraIdentifier;

use crate::abdlop_commitment::{
    AbdlopCommitmentError, AbdlopOpeningResponseOverrides, FiatShamirStage,
    build_abdlop_opening_response,
};
use crate::discrete_gaussian::MIN_SAMPLER_SEED_BYTE_LENGTH;
use crate::ntt_ring::{
    CyclotomicDegree, LatticeRingEngineConstructorParamsOverrides,
    SignedPolynomialConstructorParamsOverrides, build_lattice_ring_engine, build_signed_polynomial,
};

use super::interface::{
    MlweEnvelopeParameterSet, MlweEnvelopePopError, MlweParameterPreset, MlweSecurityCategory,
};
use super::interface_envelope_ops::IMlweEnvelopePopCapability;
use super::mock::{
    DEFAULT_MLWE_TEST_SEED, DEFAULT_MLWE_TRANSCRIPT_CONTEXT,
    MlwePopRegistrationContextConstructorParamsOverrides, build_default_mlwe_envelope_pop_engine,
    build_mlwe_pop_registration_context,
};
use super::mock_keygen_pop_ops::{
    GenerateRecipientKeypairParamsOverrides, GenerateRecipientKeypairPayloadOverrides,
    ProveShortKeyPopParamsOverrides, ProveShortKeyPopPayloadOverrides,
    VerifyShortKeyPopParamsOverrides, VerifyShortKeyPopPayloadOverrides,
    build_generate_recipient_keypair_params, build_generate_recipient_keypair_payload,
    build_prove_short_key_pop_params, build_prove_short_key_pop_payload,
    build_verify_short_key_pop_params, build_verify_short_key_pop_payload,
};

/// Covers: LC-08, BRANCH-POP-VERIFY-CATEGORY-OR-DECODE-REFUSAL, BRANCH-POP-VERIFY-SUCCESS
/// Contract: verify_short_key_pop refuses category/parameter mismatches and malformed wire bytes and accepts valid 0x09 T1 short-key PoP proofs.
/// Arrange: valid Cat3 proof, Cat5 registration context, Cat5 public key, 100-byte truncated proof, trailing-byte proof, and valid Cat3 verification inputs.
/// Act: invoke verify_short_key_pop on each invalid input and on the valid Cat3 proof.
/// Assert: mismatches and malformed encodings return CategoryMismatch, ParameterSetMismatch, and InvalidPopProofEncoding; valid proof returns ChallengeStage digest matching prover.
#[test]
fn verify_short_key_pop_refuses_category_parameter_and_wire_errors_and_accepts_valid_proof() {
    // Arrange
    let cat3 = MlweEnvelopeParameterSet::from_preset(MlweParameterPreset::Cat3SubgaussianFo)
        .expect("Cat3 preset valid");
    let cat5 = MlweEnvelopeParameterSet::from_preset(MlweParameterPreset::Cat5SubgaussianFo)
        .expect("Cat5 preset valid");
    let engine = build_default_mlwe_envelope_pop_engine();
    let seed = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::HolderSeed {
            declared_byte_length: MIN_SAMPLER_SEED_BYTE_LENGTH,
        }),
        secret_bytes: Some(DEFAULT_MLWE_TEST_SEED.to_vec()),
    });
    let kp3 = engine
        .generate_recipient_keypair(
            build_generate_recipient_keypair_params(GenerateRecipientKeypairParamsOverrides {
                parameters: Some(cat3.clone()),
            }),
            build_generate_recipient_keypair_payload(
                &seed,
                DEFAULT_MLWE_TRANSCRIPT_CONTEXT,
                GenerateRecipientKeypairPayloadOverrides,
            ),
        )
        .expect("Cat3 keypair valid");
    let kp5 = engine
        .generate_recipient_keypair(
            build_generate_recipient_keypair_params(GenerateRecipientKeypairParamsOverrides {
                parameters: Some(cat5),
            }),
            build_generate_recipient_keypair_payload(
                &seed,
                DEFAULT_MLWE_TRANSCRIPT_CONTEXT,
                GenerateRecipientKeypairPayloadOverrides,
            ),
        )
        .expect("Cat5 keypair valid");
    let ctx3 =
        build_mlwe_pop_registration_context(MlwePopRegistrationContextConstructorParamsOverrides {
            envelope_algebra: Some(EnvelopeAlgebraIdentifier::ModuleLweCat3),
            ..Default::default()
        });
    let ctx5 =
        build_mlwe_pop_registration_context(MlwePopRegistrationContextConstructorParamsOverrides {
            envelope_algebra: Some(EnvelopeAlgebraIdentifier::ModuleLweCat5),
            ..Default::default()
        });
    let proven = engine
        .prove_short_key_pop(
            build_prove_short_key_pop_params(ProveShortKeyPopParamsOverrides {
                parameters: Some(cat3.clone()),
            }),
            build_prove_short_key_pop_payload(
                &ctx3,
                &kp3.public_key,
                &kp3.secret_key,
                &seed,
                DEFAULT_MLWE_TRANSCRIPT_CONTEXT,
                ProveShortKeyPopPayloadOverrides,
            ),
        )
        .expect("Cat3 PoP proving succeeds");
    let mut trailing = proven.pop_proof.t1_pop_proof_bytes().to_vec();
    trailing.push(0xAA);

    // Act
    let cat_mismatch = engine.verify_short_key_pop(
        build_verify_short_key_pop_params(VerifyShortKeyPopParamsOverrides {
            parameters: Some(cat3.clone()),
        }),
        build_verify_short_key_pop_payload(
            &ctx5,
            &kp3.public_key,
            proven.pop_proof.t1_pop_proof_bytes(),
            VerifyShortKeyPopPayloadOverrides,
        ),
    );
    let pk_mismatch = engine.verify_short_key_pop(
        build_verify_short_key_pop_params(VerifyShortKeyPopParamsOverrides {
            parameters: Some(cat3.clone()),
        }),
        build_verify_short_key_pop_payload(
            &ctx3,
            &kp5.public_key,
            proven.pop_proof.t1_pop_proof_bytes(),
            VerifyShortKeyPopPayloadOverrides,
        ),
    );
    let too_short = engine.verify_short_key_pop(
        build_verify_short_key_pop_params(VerifyShortKeyPopParamsOverrides {
            parameters: Some(cat3.clone()),
        }),
        build_verify_short_key_pop_payload(
            &ctx3,
            &kp3.public_key,
            &[1_u8; 100],
            VerifyShortKeyPopPayloadOverrides,
        ),
    );
    let trailing_res = engine.verify_short_key_pop(
        build_verify_short_key_pop_params(VerifyShortKeyPopParamsOverrides {
            parameters: Some(cat3.clone()),
        }),
        build_verify_short_key_pop_payload(
            &ctx3,
            &kp3.public_key,
            &trailing,
            VerifyShortKeyPopPayloadOverrides,
        ),
    );
    let ok_res = engine
        .verify_short_key_pop(
            build_verify_short_key_pop_params(VerifyShortKeyPopParamsOverrides {
                parameters: Some(cat3),
            }),
            build_verify_short_key_pop_payload(
                &ctx3,
                &kp3.public_key,
                proven.pop_proof.t1_pop_proof_bytes(),
                VerifyShortKeyPopPayloadOverrides,
            ),
        )
        .expect("valid Cat3 T1 PoP proof verifies");

    // Assert
    assert_eq!(
        cat_mismatch,
        Err(MlweEnvelopePopError::CategoryMismatch {
            expected_category: MlweSecurityCategory::Cat3,
            actual_category: MlweSecurityCategory::Cat5,
        })
    );
    assert_eq!(pk_mismatch, Err(MlweEnvelopePopError::ParameterSetMismatch));
    assert_eq!(
        too_short,
        Err(MlweEnvelopePopError::InvalidPopProofEncoding)
    );
    assert_eq!(
        trailing_res,
        Err(MlweEnvelopePopError::InvalidPopProofEncoding)
    );
    assert_eq!(
        ok_res.final_chaining_digest.stage(),
        FiatShamirStage::ChallengeStage
    );
    assert_eq!(ok_res.final_chaining_digest, proven.final_chaining_digest);
} // verify_short_key_pop_refuses_category_parameter_and_wire_errors_and_accepts_valid_proof

/// Covers: LC-08, BRANCH-POP-VERIFY-CHALLENGE-OR-STAGE-REFUSAL
/// Contract: verify_short_key_pop refuses tampered registration contexts (PopChallengeMismatch) and non-symmetric challenge polynomials (AbdlopCommitment).
/// Arrange: valid Cat3 proof, registration context with altered public_key_digest, and re-serialized proof with non-symmetric challenge c[128] = 1.
/// Act: invoke verify_short_key_pop with the altered registration context and with the non-symmetric challenge proof bytes.
/// Assert: altered context returns Err(PopChallengeMismatch) and non-symmetric challenge returns Err(AbdlopCommitment(ChallengeNotConjugateSymmetric)).
#[test]
fn verify_short_key_pop_refuses_challenge_mismatch_and_invalid_symmetric_challenge() {
    // Arrange
    let cat3 = MlweEnvelopeParameterSet::from_preset(MlweParameterPreset::Cat3SubgaussianFo)
        .expect("Cat3 preset valid");
    let engine = build_default_mlwe_envelope_pop_engine();
    let seed = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::HolderSeed {
            declared_byte_length: MIN_SAMPLER_SEED_BYTE_LENGTH,
        }),
        secret_bytes: Some(DEFAULT_MLWE_TEST_SEED.to_vec()),
    });
    let kp = engine
        .generate_recipient_keypair(
            build_generate_recipient_keypair_params(GenerateRecipientKeypairParamsOverrides {
                parameters: Some(cat3.clone()),
            }),
            build_generate_recipient_keypair_payload(
                &seed,
                DEFAULT_MLWE_TRANSCRIPT_CONTEXT,
                GenerateRecipientKeypairPayloadOverrides,
            ),
        )
        .expect("Cat3 keypair valid");
    let ctx = build_mlwe_pop_registration_context(
        MlwePopRegistrationContextConstructorParamsOverrides::default(),
    );
    let proven = engine
        .prove_short_key_pop(
            build_prove_short_key_pop_params(ProveShortKeyPopParamsOverrides {
                parameters: Some(cat3.clone()),
            }),
            build_prove_short_key_pop_payload(
                &ctx,
                &kp.public_key,
                &kp.secret_key,
                &seed,
                DEFAULT_MLWE_TRANSCRIPT_CONTEXT,
                ProveShortKeyPopPayloadOverrides,
            ),
        )
        .expect("Cat3 PoP proving succeeds");
    let swapped_ctx =
        build_mlwe_pop_registration_context(MlwePopRegistrationContextConstructorParamsOverrides {
            public_key_digest: Some([0xEE_u8; 64]),
            ..Default::default()
        });

    let mut bad_c_coeffs = proven
        .pop_proof
        .challenge_polynomial()
        .coefficients()
        .to_vec();
    bad_c_coeffs[128] = 1;
    let bad_c_poly = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Primary256),
        coefficients: Some(bad_c_coeffs),
    });
    let ring_engine = build_lattice_ring_engine(LatticeRingEngineConstructorParamsOverrides);
    let gauss_engine = crate::discrete_gaussian::build_discrete_gaussian_engine(
        crate::discrete_gaussian::DiscreteGaussianEngineConstructorParamsOverrides,
    );
    let abdlop_engine = crate::abdlop_commitment::build_abdlop_commitment_engine(
        ring_engine,
        gauss_engine,
        crate::abdlop_commitment::AbdlopCommitmentEngineConstructorParamsOverrides::default(),
    );
    let bad_c_bytes = super::pop_algebra::encode_t1_pop_proof_wire(
        &ring_engine,
        &abdlop_engine,
        &super::pop_algebra::T1PopWireComponents {
            parameters: &cat3,
            commitment: proven.pop_proof.commitment(),
            projected_response: proven.pop_proof.projected_response(),
            packed_evaluations: proven.pop_proof.packed_evaluations(),
            w_high_or_full: proven.pop_proof.w_high_or_full(),
            d1_element: proven.pop_proof.d1_element(),
            v_quad_element: proven.pop_proof.v_quad_element(),
            u_mask_polynomials: proven.pop_proof.u_mask_polynomials(),
            challenge_polynomial: &bad_c_poly,
            opening_response: proven.pop_proof.opening_response(),
        },
    )
    .expect("structural wire encoding succeeds on tampered challenge polynomial");

    // Act
    let swapped_res = engine.verify_short_key_pop(
        build_verify_short_key_pop_params(VerifyShortKeyPopParamsOverrides {
            parameters: Some(cat3.clone()),
        }),
        build_verify_short_key_pop_payload(
            &swapped_ctx,
            &kp.public_key,
            proven.pop_proof.t1_pop_proof_bytes(),
            VerifyShortKeyPopPayloadOverrides,
        ),
    );
    let non_sym_res = engine.verify_short_key_pop(
        build_verify_short_key_pop_params(VerifyShortKeyPopParamsOverrides {
            parameters: Some(cat3),
        }),
        build_verify_short_key_pop_payload(
            &ctx,
            &kp.public_key,
            &bad_c_bytes,
            VerifyShortKeyPopPayloadOverrides,
        ),
    );

    // Assert
    assert_eq!(swapped_res, Err(MlweEnvelopePopError::PopChallengeMismatch));
    assert_eq!(
        non_sym_res,
        Err(MlweEnvelopePopError::AbdlopCommitment(
            AbdlopCommitmentError::ChallengeNotConjugateSymmetric { index: 128 },
        ))
    );
} // verify_short_key_pop_refuses_challenge_mismatch_and_invalid_symmetric_challenge

/// Covers: LC-08, CR-04, BRANCH-POP-VERIFY-RANGE-TRACE-OR-OPENING-REFUSAL, BRANCH-POP-VERIFY-NORM-OR-KEY-RELATION-MISMATCH
/// Contract: verify_short_key_pop surfaces ABDLOP opening refusals and refuses tampered quadratic norm or R_p linear key-relation proofs when QROM challenges replay cleanly.
/// Arrange: valid Cat3 proof, proof with corrupted compression_hints[0] breaking ABDLOP opening, forged v_quad proof, and forged u_mask proof.
/// Act: invoke verify_short_key_pop on the corrupted-hint proof, forged v_quad proof, and forged u_mask proof.
/// Assert: corrupted hint returns Err(AbdlopCommitment(OpeningRelationMismatch)), forged v_quad returns Err(PopQuadraticNormRelationMismatch), and forged u_mask returns Err(PopLinearKeyRelationMismatch).
#[test]
fn verify_short_key_pop_refuses_opening_violation_and_quadratic_norm_or_linear_key_mismatches() {
    // Arrange
    let cat3 = MlweEnvelopeParameterSet::from_preset(MlweParameterPreset::Cat3SubgaussianFo)
        .expect("Cat3 preset valid");
    let engine = build_default_mlwe_envelope_pop_engine();
    let ring_engine = build_lattice_ring_engine(LatticeRingEngineConstructorParamsOverrides);
    let gauss_engine = crate::discrete_gaussian::build_discrete_gaussian_engine(
        crate::discrete_gaussian::DiscreteGaussianEngineConstructorParamsOverrides,
    );
    let abdlop_engine = crate::abdlop_commitment::build_abdlop_commitment_engine(
        ring_engine,
        gauss_engine,
        crate::abdlop_commitment::AbdlopCommitmentEngineConstructorParamsOverrides::default(),
    );
    let seed = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::HolderSeed {
            declared_byte_length: MIN_SAMPLER_SEED_BYTE_LENGTH,
        }),
        secret_bytes: Some(DEFAULT_MLWE_TEST_SEED.to_vec()),
    });
    let kp = engine
        .generate_recipient_keypair(
            build_generate_recipient_keypair_params(GenerateRecipientKeypairParamsOverrides {
                parameters: Some(cat3.clone()),
            }),
            build_generate_recipient_keypair_payload(
                &seed,
                DEFAULT_MLWE_TRANSCRIPT_CONTEXT,
                GenerateRecipientKeypairPayloadOverrides,
            ),
        )
        .expect("Cat3 keypair valid");
    let ctx = build_mlwe_pop_registration_context(
        MlwePopRegistrationContextConstructorParamsOverrides::default(),
    );
    let proven = engine
        .prove_short_key_pop(
            build_prove_short_key_pop_params(ProveShortKeyPopParamsOverrides {
                parameters: Some(cat3.clone()),
            }),
            build_prove_short_key_pop_payload(
                &ctx,
                &kp.public_key,
                &kp.secret_key,
                &seed,
                DEFAULT_MLWE_TRANSCRIPT_CONTEXT,
                ProveShortKeyPopPayloadOverrides,
            ),
        )
        .expect("Cat3 PoP proving succeeds");

    let mut tampered_hints = proven
        .pop_proof
        .opening_response()
        .compression_hints
        .clone()
        .expect("CompressingRegimeB opening carries compression_hints");
    let mut h0 = tampered_hints[0].coefficients().to_vec();
    h0[0] = h0[0].saturating_add(1);
    tampered_hints[0] = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Primary256),
        coefficients: Some(h0),
    });
    let bad_opening = build_abdlop_opening_response(AbdlopOpeningResponseOverrides {
        z1: Some(proven.pop_proof.opening_response().z1.clone()),
        z2_response: Some(proven.pop_proof.opening_response().z2_response.clone()),
        compression_hints: Some(Some(tampered_hints)),
        ..Default::default()
    });
    let bad_opening_bytes = super::pop_algebra::encode_t1_pop_proof_wire(
        &ring_engine,
        &abdlop_engine,
        &super::pop_algebra::T1PopWireComponents {
            parameters: &cat3,
            commitment: proven.pop_proof.commitment(),
            projected_response: proven.pop_proof.projected_response(),
            packed_evaluations: proven.pop_proof.packed_evaluations(),
            w_high_or_full: proven.pop_proof.w_high_or_full(),
            d1_element: proven.pop_proof.d1_element(),
            v_quad_element: proven.pop_proof.v_quad_element(),
            u_mask_polynomials: proven.pop_proof.u_mask_polynomials(),
            challenge_polynomial: proven.pop_proof.challenge_polynomial(),
            opening_response: &bad_opening,
        },
    )
    .expect("tampered opening wire encoding succeeds");

    let bad_quad_bytes = engine
        .prove_short_key_pop_with_mode(
            build_prove_short_key_pop_params(ProveShortKeyPopParamsOverrides {
                parameters: Some(cat3.clone()),
            }),
            build_prove_short_key_pop_payload(
                &ctx,
                &kp.public_key,
                &kp.secret_key,
                &seed,
                b"forged-vquad-test",
                ProveShortKeyPopPayloadOverrides,
            ),
            super::pop_ops::PopTestCorruptionMode::CorruptVQuad,
        )
        .expect("forged v_quad proof constructs")
        .pop_proof
        .t1_pop_proof_bytes()
        .to_vec();
    let bad_key_rel_bytes = engine
        .prove_short_key_pop_with_mode(
            build_prove_short_key_pop_params(ProveShortKeyPopParamsOverrides {
                parameters: Some(cat3.clone()),
            }),
            build_prove_short_key_pop_payload(
                &ctx,
                &kp.public_key,
                &kp.secret_key,
                &seed,
                b"forged-umask-test",
                ProveShortKeyPopPayloadOverrides,
            ),
            super::pop_ops::PopTestCorruptionMode::CorruptUMask,
        )
        .expect("forged u_mask proof constructs")
        .pop_proof
        .t1_pop_proof_bytes()
        .to_vec();

    // Act
    let opening_res = engine.verify_short_key_pop(
        build_verify_short_key_pop_params(VerifyShortKeyPopParamsOverrides {
            parameters: Some(cat3.clone()),
        }),
        build_verify_short_key_pop_payload(
            &ctx,
            &kp.public_key,
            &bad_opening_bytes,
            VerifyShortKeyPopPayloadOverrides,
        ),
    );
    let quad_res = engine.verify_short_key_pop(
        build_verify_short_key_pop_params(VerifyShortKeyPopParamsOverrides {
            parameters: Some(cat3.clone()),
        }),
        build_verify_short_key_pop_payload(
            &ctx,
            &kp.public_key,
            &bad_quad_bytes,
            VerifyShortKeyPopPayloadOverrides,
        ),
    );
    let key_rel_res = engine.verify_short_key_pop(
        build_verify_short_key_pop_params(VerifyShortKeyPopParamsOverrides {
            parameters: Some(cat3),
        }),
        build_verify_short_key_pop_payload(
            &ctx,
            &kp.public_key,
            &bad_key_rel_bytes,
            VerifyShortKeyPopPayloadOverrides,
        ),
    );

    // Assert
    assert_eq!(
        opening_res,
        Err(MlweEnvelopePopError::AbdlopCommitment(
            AbdlopCommitmentError::OpeningRelationMismatch,
        ))
    );
    assert_eq!(
        quad_res,
        Err(MlweEnvelopePopError::PopQuadraticNormRelationMismatch)
    );
    assert_eq!(
        key_rel_res,
        Err(MlweEnvelopePopError::PopLinearKeyRelationMismatch)
    );
} // verify_short_key_pop_refuses_opening_violation_and_quadratic_norm_or_linear_key_mismatches
