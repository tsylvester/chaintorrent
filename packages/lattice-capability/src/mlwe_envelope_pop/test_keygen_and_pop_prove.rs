//! Unit tests proving `B_0` public-matrix expansion, deterministic recipient keypair generation, and public/secret key
//! codecs for [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretMaterialKind, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};
use protocol_products::envelope_and_pop_forms::MLWE_MATRIX_SEED_B_BYTES;

use crate::discrete_gaussian::{
    CBD2_ABS_BOUND, MAX_SAMPLER_SEED_BYTE_LENGTH, MAX_TRANSCRIPT_CONTEXT_BYTE_LENGTH,
    MIN_SAMPLER_SEED_BYTE_LENGTH,
};
use crate::ntt_ring::{
    CyclotomicDegree, ILatticeRingCapability, LatticeRingEngineConstructorParamsOverrides,
    LatticeRingError, PackBitPackedPolynomialParamsOverrides,
    PackBitPackedPolynomialPayloadOverrides, PackSecretPolynomialsParamsOverrides,
    PackSecretPolynomialsPayloadOverrides, RingPolynomialConstructorParamsOverrides,
    SignedPolynomialConstructorParamsOverrides, build_lattice_ring_engine,
    build_pack_bit_packed_polynomial_params, build_pack_bit_packed_polynomial_payload,
    build_pack_secret_polynomials_params, build_pack_secret_polynomials_payload,
    build_ring_polynomial, build_signed_polynomial,
};

use super::interface::{MlweEnvelopePopError, MlwePackedComponent};
use super::interface_envelope_ops::IMlweEnvelopePopCapability;
use super::mock::{
    DEFAULT_MLWE_TEST_SEED, DEFAULT_MLWE_TRANSCRIPT_CONTEXT,
    MlweEnvelopeParameterSetConstructorParamsOverrides, build_default_mlwe_envelope_pop_engine,
    build_mlwe_envelope_parameter_set,
};
use super::mock_keygen_pop_ops::{
    DecodeRecipientPublicKeyParamsOverrides, DecodeRecipientPublicKeyPayloadOverrides,
    DecodeRecipientSecretKeyParamsOverrides, DecodeRecipientSecretKeyPayloadOverrides,
    ExpandRecipientMatrixParamsOverrides, ExpandRecipientMatrixPayloadOverrides,
    GenerateRecipientKeypairParamsOverrides, GenerateRecipientKeypairPayloadOverrides,
    build_decode_recipient_public_key_params, build_decode_recipient_public_key_payload,
    build_decode_recipient_secret_key_params, build_decode_recipient_secret_key_payload,
    build_expand_recipient_matrix_params, build_expand_recipient_matrix_payload,
    build_generate_recipient_keypair_params, build_generate_recipient_keypair_payload,
};

/// Covers: CR-04@v2, LC-08, BRANCH-EXPAND-B0-ZERO-SEED, BRANCH-EXPAND-B0-SUCCESS
/// Contract: expand_recipient_public_matrix refuses all-zero matrix_seed_b and deterministically expands B_0 on non-zero seeds.
/// Arrange: Cat3SubgaussianFo parameter set, zero [0; 32] seed, and non-zero DEFAULT_MLWE_TEST_SEED.
/// Act: invoke expand_recipient_public_matrix on zero seed and twice on DEFAULT_MLWE_TEST_SEED.
/// Assert: zero seed returns Err(ZeroMatrixSeed) and non-zero seed reproduces identical nu_env x nu_env B_0 matrices.
#[test]
fn expand_recipient_public_matrix_refuses_zero_seed_and_replays_deterministically() {
    // Arrange
    let parameters = build_mlwe_envelope_parameter_set(
        MlweEnvelopeParameterSetConstructorParamsOverrides::default(),
    );
    let engine = build_default_mlwe_envelope_pop_engine();

    // Act
    let zero_res = engine.expand_recipient_public_matrix(
        build_expand_recipient_matrix_params(ExpandRecipientMatrixParamsOverrides {
            parameters: Some(parameters.clone()),
        }),
        build_expand_recipient_matrix_payload(ExpandRecipientMatrixPayloadOverrides {
            matrix_seed_b: Some([0_u8; MLWE_MATRIX_SEED_B_BYTES]),
        }),
    );
    let first = engine
        .expand_recipient_public_matrix(
            build_expand_recipient_matrix_params(ExpandRecipientMatrixParamsOverrides {
                parameters: Some(parameters.clone()),
            }),
            build_expand_recipient_matrix_payload(ExpandRecipientMatrixPayloadOverrides::default()),
        )
        .expect("non-zero seed expands B_0")
        .matrix;
    let second = engine
        .expand_recipient_public_matrix(
            build_expand_recipient_matrix_params(ExpandRecipientMatrixParamsOverrides {
                parameters: Some(parameters.clone()),
            }),
            build_expand_recipient_matrix_payload(ExpandRecipientMatrixPayloadOverrides::default()),
        )
        .expect("non-zero seed replays B_0")
        .matrix;

    // Assert
    assert_eq!(zero_res, Err(MlweEnvelopePopError::ZeroMatrixSeed));
    assert_eq!(first, second);
    assert_eq!(first.parameters(), &parameters);
    assert_eq!(first.matrix_seed_b(), &DEFAULT_MLWE_TEST_SEED);
    assert_eq!(first.rows().len(), parameters.nu_env());
} // expand_recipient_public_matrix_refuses_zero_seed_and_replays_deterministically

/// Covers: CR-04@v2, LC-08, BRANCH-KEYGEN-BOUNDS-INVALID, BRANCH-KEYGEN-SUCCESS
/// Contract: generate_recipient_keypair refuses out-of-bounds seeds or transcript contexts and deterministically produces (seed_B, t_B, s_B) with ||t_B - B_0^T s_B||_inf <= 2.
/// Arrange: 16-byte short seed, 65_537-byte oversized transcript context, and valid 32-byte HolderSeed.
/// Act: invoke generate_recipient_keypair on both invalid payloads and twice on the valid 32-byte seed, and reconstruct short witness w_pop = (s_B, e_B).
/// Assert: invalid calls return SeedByteLengthOutOfBounds and TranscriptContextExceedsMaximum, while valid calls match bit-for-bit within packed bounds and satisfy ||t_B - B_0^T s_B||_inf <= 2 across 8 short witness polynomials.
#[test]
fn generate_recipient_keypair_enforces_seed_and_context_bounds_and_generates_valid_mlwe_relation() {
    // Arrange
    let parameters = build_mlwe_envelope_parameter_set(
        MlweEnvelopeParameterSetConstructorParamsOverrides::default(),
    );
    let engine = build_default_mlwe_envelope_pop_engine();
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
        secret_bytes: Some(DEFAULT_MLWE_TEST_SEED.to_vec()),
    });
    let oversized_ctx = vec![0xAA_u8; MAX_TRANSCRIPT_CONTEXT_BYTE_LENGTH + 1];

    // Act
    let short_res = engine.generate_recipient_keypair(
        build_generate_recipient_keypair_params(GenerateRecipientKeypairParamsOverrides {
            parameters: Some(parameters.clone()),
        }),
        build_generate_recipient_keypair_payload(
            &short_seed,
            DEFAULT_MLWE_TRANSCRIPT_CONTEXT,
            GenerateRecipientKeypairPayloadOverrides,
        ),
    );
    let ctx_res = engine.generate_recipient_keypair(
        build_generate_recipient_keypair_params(GenerateRecipientKeypairParamsOverrides {
            parameters: Some(parameters.clone()),
        }),
        build_generate_recipient_keypair_payload(
            &valid_seed,
            &oversized_ctx,
            GenerateRecipientKeypairPayloadOverrides,
        ),
    );
    let kp1 = engine
        .generate_recipient_keypair(
            build_generate_recipient_keypair_params(GenerateRecipientKeypairParamsOverrides {
                parameters: Some(parameters.clone()),
            }),
            build_generate_recipient_keypair_payload(
                &valid_seed,
                DEFAULT_MLWE_TRANSCRIPT_CONTEXT,
                GenerateRecipientKeypairPayloadOverrides,
            ),
        )
        .expect("valid seed generates keypair");
    let kp2 = engine
        .generate_recipient_keypair(
            build_generate_recipient_keypair_params(GenerateRecipientKeypairParamsOverrides {
                parameters: Some(parameters.clone()),
            }),
            build_generate_recipient_keypair_payload(
                &valid_seed,
                DEFAULT_MLWE_TRANSCRIPT_CONTEXT,
                GenerateRecipientKeypairPayloadOverrides,
            ),
        )
        .expect("valid seed replays keypair");
    let reconstructed_w_pop = engine.reconstruct_short_witness_w_pop(
        &parameters,
        &kp1.public_matrix,
        &kp1.public_key,
        kp1.secret_key.s_b_polynomials(),
    );

    // Assert
    assert_eq!(
        short_res,
        Err(MlweEnvelopePopError::SeedByteLengthOutOfBounds {
            min_byte_length: MIN_SAMPLER_SEED_BYTE_LENGTH,
            max_byte_length: MAX_SAMPLER_SEED_BYTE_LENGTH,
            actual_byte_length: 16,
        })
    );
    assert_eq!(
        ctx_res,
        Err(MlweEnvelopePopError::TranscriptContextExceedsMaximum {
            max_byte_length: MAX_TRANSCRIPT_CONTEXT_BYTE_LENGTH,
            actual_byte_length: MAX_TRANSCRIPT_CONTEXT_BYTE_LENGTH + 1,
        })
    );
    assert_eq!(kp1.public_key, kp2.public_key);
    assert_eq!(kp1.secret_key, kp2.secret_key);
    assert_eq!(
        kp1.public_key.public_vector_t_b().len(),
        parameters.t_b_packed_bytes()
    );
    assert_eq!(
        kp1.secret_key
            .short_secret_s_b()
            .form_descriptor()
            .declared_byte_length(),
        parameters.secret_key_packed_bytes()
    );
    assert_eq!(
        reconstructed_w_pop
            .expect("generated keypair satisfies ||t_B - B_0^T s_B||_inf <= 2")
            .len(),
        8
    );
} // generate_recipient_keypair_enforces_seed_and_context_bounds_and_generates_valid_mlwe_relation

/// Covers: CR-04@v2, LC-08, BRANCH-DECODE-PUBLIC-KEY-REFUSAL, BRANCH-DECODE-PUBLIC-KEY-SUCCESS, BRANCH-DECODE-SECRET-KEY-REFUSAL, BRANCH-DECODE-SECRET-KEY-SUCCESS
/// Contract: decode_recipient_public_key and decode_recipient_secret_key refuse zero seeds, wrong byte lengths, wrong material kinds, and all-zero payloads, and round-trip generated keys.
/// Arrange: generated Cat3 keypair, zero matrix_seed_b, truncated public_vector_t_b, all-zero packed t_B, wrong-kind HolderSeed wrapper, all-zero packed s_B, and valid generated keys.
/// Act: invoke decode_recipient_public_key and decode_recipient_secret_key on each invalid and valid input.
/// Assert: invalid calls return ZeroMatrixSeed, PackedByteLengthMismatch, DegenerateZeroPublicKey, LatticeRing, and DegenerateZeroSecretKey; valid calls equal kp.public_key and kp.secret_key.
#[test]
fn decode_recipient_public_and_secret_keys_refuse_malformed_or_zero_keys_and_round_trip_valid_keys()
{
    // Arrange
    let parameters = build_mlwe_envelope_parameter_set(
        MlweEnvelopeParameterSetConstructorParamsOverrides::default(),
    );
    let engine = build_default_mlwe_envelope_pop_engine();
    let ring_engine = build_lattice_ring_engine(LatticeRingEngineConstructorParamsOverrides);
    let seed = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::HolderSeed {
            declared_byte_length: MIN_SAMPLER_SEED_BYTE_LENGTH,
        }),
        secret_bytes: Some(DEFAULT_MLWE_TEST_SEED.to_vec()),
    });
    let kp = engine
        .generate_recipient_keypair(
            build_generate_recipient_keypair_params(GenerateRecipientKeypairParamsOverrides {
                parameters: Some(parameters.clone()),
            }),
            build_generate_recipient_keypair_payload(
                &seed,
                DEFAULT_MLWE_TRANSCRIPT_CONTEXT,
                GenerateRecipientKeypairPayloadOverrides,
            ),
        )
        .expect("valid keypair");

    let zero_ring = build_ring_polynomial(RingPolynomialConstructorParamsOverrides {
        ring: Some(parameters.payload_ring().clone()),
        coefficients: Some(vec![0_u64; 256]),
    });
    let single_zero_tb = ring_engine
        .pack_bit_packed_polynomial(
            build_pack_bit_packed_polynomial_params(PackBitPackedPolynomialParamsOverrides {
                ring: Some(parameters.payload_ring().clone()),
                bit_width: Some(parameters.payload_ring().modulus_bits()),
            }),
            build_pack_bit_packed_polynomial_payload(
                &zero_ring,
                PackBitPackedPolynomialPayloadOverrides,
            ),
        )
        .expect("zero ring packs")
        .bytes;
    let all_zero_tb: Vec<u8> = std::iter::repeat_n(single_zero_tb, parameters.nu_env())
        .flatten()
        .collect();

    let wrong_kind_sk = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::HolderSeed {
            declared_byte_length: parameters.secret_key_packed_bytes(),
        }),
        secret_bytes: None,
    });
    let zero_signed = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Primary256),
        coefficients: Some(vec![0_i64; 256]),
    });
    let zero_sk_polys = vec![zero_signed; parameters.nu_env()];
    let all_zero_sk = ring_engine
        .pack_secret_polynomials(
            build_pack_secret_polynomials_params(PackSecretPolynomialsParamsOverrides {
                degree: Some(CyclotomicDegree::Primary256),
                coefficient_bound: Some(CBD2_ABS_BOUND),
                material_kind: Some(SecretMaterialKind::RecipientEnvelopeSecret),
            }),
            build_pack_secret_polynomials_payload(
                &zero_sk_polys,
                PackSecretPolynomialsPayloadOverrides,
            ),
        )
        .expect("zero signed vector packs")
        .secret_wrapper;

    // Act
    let pk_zero_seed = engine.decode_recipient_public_key(
        build_decode_recipient_public_key_params(DecodeRecipientPublicKeyParamsOverrides {
            parameters: Some(parameters.clone()),
        }),
        build_decode_recipient_public_key_payload(
            kp.public_key.public_vector_t_b(),
            DecodeRecipientPublicKeyPayloadOverrides {
                matrix_seed_b: Some([0_u8; MLWE_MATRIX_SEED_B_BYTES]),
            },
        ),
    );
    let pk_bad_len = engine.decode_recipient_public_key(
        build_decode_recipient_public_key_params(DecodeRecipientPublicKeyParamsOverrides {
            parameters: Some(parameters.clone()),
        }),
        build_decode_recipient_public_key_payload(
            &[1_u8; 32],
            DecodeRecipientPublicKeyPayloadOverrides::default(),
        ),
    );
    let pk_all_zero = engine.decode_recipient_public_key(
        build_decode_recipient_public_key_params(DecodeRecipientPublicKeyParamsOverrides {
            parameters: Some(parameters.clone()),
        }),
        build_decode_recipient_public_key_payload(
            &all_zero_tb,
            DecodeRecipientPublicKeyPayloadOverrides::default(),
        ),
    );
    let pk_ok = engine
        .decode_recipient_public_key(
            build_decode_recipient_public_key_params(DecodeRecipientPublicKeyParamsOverrides {
                parameters: Some(parameters.clone()),
            }),
            build_decode_recipient_public_key_payload(
                kp.public_key.public_vector_t_b(),
                DecodeRecipientPublicKeyPayloadOverrides {
                    matrix_seed_b: Some(*kp.public_key.matrix_seed_b()),
                },
            ),
        )
        .expect("valid public key decodes")
        .public_key;

    let sk_wrong_kind = engine.decode_recipient_secret_key(
        build_decode_recipient_secret_key_params(DecodeRecipientSecretKeyParamsOverrides {
            parameters: Some(parameters.clone()),
        }),
        build_decode_recipient_secret_key_payload(
            &wrong_kind_sk,
            DecodeRecipientSecretKeyPayloadOverrides,
        ),
    );
    let sk_all_zero = engine.decode_recipient_secret_key(
        build_decode_recipient_secret_key_params(DecodeRecipientSecretKeyParamsOverrides {
            parameters: Some(parameters.clone()),
        }),
        build_decode_recipient_secret_key_payload(
            &all_zero_sk,
            DecodeRecipientSecretKeyPayloadOverrides,
        ),
    );
    let sk_ok = engine
        .decode_recipient_secret_key(
            build_decode_recipient_secret_key_params(DecodeRecipientSecretKeyParamsOverrides {
                parameters: Some(parameters),
            }),
            build_decode_recipient_secret_key_payload(
                kp.secret_key.short_secret_s_b(),
                DecodeRecipientSecretKeyPayloadOverrides,
            ),
        )
        .expect("valid secret key decodes")
        .secret_key;

    // Assert
    assert_eq!(pk_zero_seed, Err(MlweEnvelopePopError::ZeroMatrixSeed));
    assert_eq!(
        pk_bad_len,
        Err(MlweEnvelopePopError::PackedByteLengthMismatch {
            component: MlwePackedComponent::PublicVectorTb,
            expected_bytes: 3_840,
            actual_bytes: 32,
        })
    );
    assert_eq!(
        pk_all_zero,
        Err(MlweEnvelopePopError::DegenerateZeroPublicKey)
    );
    assert_eq!(pk_ok, kp.public_key);
    assert_eq!(
        sk_wrong_kind,
        Err(MlweEnvelopePopError::LatticeRing(
            LatticeRingError::SecretMaterialKindMismatch {
                expected_kind: SecretMaterialKind::RecipientEnvelopeSecret,
                actual_kind: SecretMaterialKind::HolderSeed,
            }
        ))
    );
    assert_eq!(
        sk_all_zero,
        Err(MlweEnvelopePopError::DegenerateZeroSecretKey)
    );
    assert_eq!(sk_ok, kp.secret_key);
} // decode_recipient_public_and_secret_keys_refuse_malformed_or_zero_keys_and_round_trip_valid_keys
