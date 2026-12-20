//! Unit tests proving `A_{str}` stream-matrix expansion, `MlweSampledWrapCoins` sampling/packing/unpacking,
//! scoped `SingleUseWrapper` wrap-coin custody and non-consuming receipt inspection, and `C12-MP` `e_{rest}`
//! credential tail packing/unpacking branches for [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretMaterialKind, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{SingleUseFormDescriptor, SingleUseWrapperError};
use protocol_products::credential_forms::IdentityScope;
use protocol_products::envelope_and_pop_forms::MLWE_MATRIX_SEED_B_BYTES;

use crate::discrete_gaussian::{
    MAX_SAMPLER_SEED_BYTE_LENGTH, MAX_TRANSCRIPT_CONTEXT_BYTE_LENGTH, MIN_SAMPLER_SEED_BYTE_LENGTH,
    TERNARY_ABS_BOUND,
};
use crate::ntt_ring::{
    CyclotomicDegree, ILatticeRingCapability, LatticeRingEngineConstructorParamsOverrides,
    LatticeRingError, PackSecretPolynomialsParamsOverrides, PackSecretPolynomialsPayloadOverrides,
    SignedPolynomialConstructorParamsOverrides, build_lattice_ring_engine,
    build_pack_secret_polynomials_params, build_pack_secret_polynomials_payload,
    build_signed_polynomial,
};

use super::interface::{
    MlweEnvelopeParameterSet, MlweEnvelopePopError, MlwePackedComponent, MlweParameterPreset,
    POP_BINDING_DIGEST_BYTES,
};
use super::interface_envelope_ops::IMlweEnvelopePopCapability;
use super::mock::{
    DEFAULT_MLWE_PARAMETER_SET_DIGEST, DEFAULT_MLWE_TEST_SEED, DEFAULT_MLWE_TRANSCRIPT_CONTEXT,
    build_default_mlwe_envelope_pop_engine, build_seeded_e_rest_vector,
};
use super::mock_envelope_ops::{
    EncodeSingleUseWrapCoinsParamsOverrides, EncodeSingleUseWrapCoinsPayloadOverrides,
    ExpandStreamMatrixParamsOverrides, ExpandStreamMatrixPayloadOverrides,
    InspectSingleUseWrapCoinsParamsOverrides, InspectSingleUseWrapCoinsPayloadOverrides,
    PackCredentialERestParamsOverrides, PackCredentialERestPayloadOverrides,
    PackWrapCoinsParamsOverrides, PackWrapCoinsPayloadOverrides, SampleWrapCoinsParamsOverrides,
    SampleWrapCoinsPayloadOverrides, UnpackCredentialERestParamsOverrides,
    UnpackCredentialERestPayloadOverrides, UnpackWrapCoinsParamsOverrides,
    UnpackWrapCoinsPayloadOverrides, build_encode_single_use_wrap_coins_params,
    build_encode_single_use_wrap_coins_payload, build_expand_stream_matrix_params,
    build_expand_stream_matrix_payload, build_inspect_single_use_wrap_coins_params,
    build_inspect_single_use_wrap_coins_payload, build_pack_credential_e_rest_params,
    build_pack_credential_e_rest_payload, build_pack_wrap_coins_params,
    build_pack_wrap_coins_payload, build_sample_wrap_coins_params, build_sample_wrap_coins_payload,
    build_unpack_credential_e_rest_params, build_unpack_credential_e_rest_payload,
    build_unpack_wrap_coins_params, build_unpack_wrap_coins_payload,
};

/// Covers: CR-04@v2, BRANCH-EXPAND-STREAM-MATRIX-ZERO-INPUT, BRANCH-EXPAND-STREAM-MATRIX-SUCCESS
/// Contract: expand_stream_matrix refuses all-zero parameter_set_digest or matrix_seed_b and deterministically expands A_{str} on non-zero inputs.
/// Arrange: Cat3SubgaussianFo parameter set, zero digest, zero seed, and non-zero (DEFAULT_MLWE_PARAMETER_SET_DIGEST, DEFAULT_MLWE_TEST_SEED).
/// Act: invoke expand_stream_matrix on zero digest, zero seed, and twice on valid non-zero inputs.
/// Assert: zero inputs return ZeroParameterSetDigest and ZeroMatrixSeed; valid inputs replay e_rest_len x nu_env A_{str} identically.
#[test]
fn expand_stream_matrix_refuses_zero_digest_or_seed_and_replays_deterministically() {
    // Arrange
    let parameters = MlweEnvelopeParameterSet::from_preset(MlweParameterPreset::Cat3SubgaussianFo)
        .expect("Cat3 preset valid");
    let engine = build_default_mlwe_envelope_pop_engine();

    // Act
    let zero_digest_res = engine.expand_stream_matrix(
        build_expand_stream_matrix_params(ExpandStreamMatrixParamsOverrides {
            parameters: Some(parameters.clone()),
        }),
        build_expand_stream_matrix_payload(ExpandStreamMatrixPayloadOverrides {
            parameter_set_digest: Some([0_u8; POP_BINDING_DIGEST_BYTES]),
            matrix_seed_b: Some(DEFAULT_MLWE_TEST_SEED),
        }),
    );
    let zero_seed_res = engine.expand_stream_matrix(
        build_expand_stream_matrix_params(ExpandStreamMatrixParamsOverrides {
            parameters: Some(parameters.clone()),
        }),
        build_expand_stream_matrix_payload(ExpandStreamMatrixPayloadOverrides {
            parameter_set_digest: Some(DEFAULT_MLWE_PARAMETER_SET_DIGEST),
            matrix_seed_b: Some([0_u8; MLWE_MATRIX_SEED_B_BYTES]),
        }),
    );
    let first = engine
        .expand_stream_matrix(
            build_expand_stream_matrix_params(ExpandStreamMatrixParamsOverrides {
                parameters: Some(parameters.clone()),
            }),
            build_expand_stream_matrix_payload(ExpandStreamMatrixPayloadOverrides::default()),
        )
        .expect("non-zero inputs expand stream matrix")
        .stream_matrix;
    let second = engine
        .expand_stream_matrix(
            build_expand_stream_matrix_params(ExpandStreamMatrixParamsOverrides {
                parameters: Some(parameters.clone()),
            }),
            build_expand_stream_matrix_payload(ExpandStreamMatrixPayloadOverrides::default()),
        )
        .expect("non-zero inputs replay stream matrix")
        .stream_matrix;

    // Assert
    assert_eq!(
        zero_digest_res,
        Err(MlweEnvelopePopError::ZeroParameterSetDigest)
    );
    assert_eq!(zero_seed_res, Err(MlweEnvelopePopError::ZeroMatrixSeed));
    assert_eq!(first, second);
    assert_eq!(first.rows().len(), parameters.e_rest_len());
    assert_eq!(
        first.parameter_set_digest(),
        &DEFAULT_MLWE_PARAMETER_SET_DIGEST
    );
} // expand_stream_matrix_refuses_zero_digest_or_seed_and_replays_deterministically

/// Covers: CR-04@v2, BRANCH-SAMPLE-COINS-BOUNDS-INVALID, BRANCH-SAMPLE-COINS-SUCCESS, BRANCH-PACK-COINS-MISMATCH, BRANCH-PACK-COINS-SUCCESS, BRANCH-UNPACK-COINS-REFUSAL, BRANCH-UNPACK-COINS-SUCCESS
/// Contract: wrap-coin sampling, packing, and unpacking enforce seed/context bounds, parameter alignment, ProtocolWitness kind, byte width, and amplitude bounds, and round-trip cleanly.
/// Arrange: Cat3 and Cat5 presets, 16-byte short seed, oversized context, valid 32-byte seed, wrong-kind HolderSeed wrapper, wrong-width ProtocolWitness wrapper, and out-of-range ternary bit-pattern.
/// Act: sample, pack, and unpack wrap coins across all invalid and valid inputs.
/// Assert: invalid calls return SeedByteLengthOutOfBounds, TranscriptContextExceedsMaximum, ParameterSetMismatch, SecretMaterialKindMismatch, PackedByteLengthMismatch, and SecretCoefficientOutOfBounds; valid coins round-trip identically.
#[test]
fn wrap_coins_sampling_packing_and_unpacking_enforce_bounds_and_round_trip() {
    // Arrange
    let cat3 = MlweEnvelopeParameterSet::from_preset(MlweParameterPreset::Cat3SubgaussianFo)
        .expect("Cat3 preset valid");
    let cat5 = MlweEnvelopeParameterSet::from_preset(MlweParameterPreset::Cat5SubgaussianFo)
        .expect("Cat5 preset valid");
    let engine = build_default_mlwe_envelope_pop_engine();
    let short_seed = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::EntropyDraw {
            declared_byte_length: 16,
        }),
        secret_bytes: Some(vec![0x12_u8; 16]),
    });
    let valid_seed = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::EntropyDraw {
            declared_byte_length: MIN_SAMPLER_SEED_BYTE_LENGTH,
        }),
        secret_bytes: Some(DEFAULT_MLWE_TEST_SEED.to_vec()),
    });
    let oversized_ctx = vec![0xBB_u8; MAX_TRANSCRIPT_CONTEXT_BYTE_LENGTH + 1];
    let wrong_kind = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::HolderSeed {
            declared_byte_length: cat3.wrap_coins_packed_bytes(),
        }),
        secret_bytes: None,
    });
    let wrong_len = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::ProtocolWitness {
            declared_byte_length: 256,
        }),
        secret_bytes: None,
    });
    // Biased 2-bit ternary value 3 (0b11 -> 3 - 1 = +2 > TERNARY_ABS_BOUND = 1) in byte 0:
    let mut bad_coin_bytes = vec![0_u8; cat3.wrap_coins_packed_bytes()];
    bad_coin_bytes[0] = 0b0000_0011;
    let oob_coins_wrapper = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::ProtocolWitness {
            declared_byte_length: cat3.wrap_coins_packed_bytes(),
        }),
        secret_bytes: Some(bad_coin_bytes),
    });

    // Act
    let short_res = engine.sample_wrap_coins(
        build_sample_wrap_coins_params(SampleWrapCoinsParamsOverrides {
            parameters: Some(cat3.clone()),
        }),
        build_sample_wrap_coins_payload(
            &short_seed,
            DEFAULT_MLWE_TRANSCRIPT_CONTEXT,
            SampleWrapCoinsPayloadOverrides,
        ),
    );
    let ctx_res = engine.sample_wrap_coins(
        build_sample_wrap_coins_params(SampleWrapCoinsParamsOverrides {
            parameters: Some(cat3.clone()),
        }),
        build_sample_wrap_coins_payload(
            &valid_seed,
            &oversized_ctx,
            SampleWrapCoinsPayloadOverrides,
        ),
    );
    let coins = engine
        .sample_wrap_coins(
            build_sample_wrap_coins_params(SampleWrapCoinsParamsOverrides {
                parameters: Some(cat3.clone()),
            }),
            build_sample_wrap_coins_payload(
                &valid_seed,
                DEFAULT_MLWE_TRANSCRIPT_CONTEXT,
                SampleWrapCoinsPayloadOverrides,
            ),
        )
        .expect("valid wrap coins")
        .wrap_coins;
    let pack_mismatch = engine.pack_wrap_coins(
        build_pack_wrap_coins_params(PackWrapCoinsParamsOverrides {
            parameters: Some(cat5),
        }),
        build_pack_wrap_coins_payload(&coins, PackWrapCoinsPayloadOverrides),
    );
    let packed = engine
        .pack_wrap_coins(
            build_pack_wrap_coins_params(PackWrapCoinsParamsOverrides {
                parameters: Some(cat3.clone()),
            }),
            build_pack_wrap_coins_payload(&coins, PackWrapCoinsPayloadOverrides),
        )
        .expect("coins pack cleanly")
        .lattice_wrap_coins;
    let unpack_kind_err = engine.unpack_wrap_coins(
        build_unpack_wrap_coins_params(UnpackWrapCoinsParamsOverrides {
            parameters: Some(cat3.clone()),
        }),
        build_unpack_wrap_coins_payload(&wrong_kind, UnpackWrapCoinsPayloadOverrides),
    );
    let unpack_len_err = engine.unpack_wrap_coins(
        build_unpack_wrap_coins_params(UnpackWrapCoinsParamsOverrides {
            parameters: Some(cat3.clone()),
        }),
        build_unpack_wrap_coins_payload(&wrong_len, UnpackWrapCoinsPayloadOverrides),
    );
    let unpack_oob_err = engine.unpack_wrap_coins(
        build_unpack_wrap_coins_params(UnpackWrapCoinsParamsOverrides {
            parameters: Some(cat3.clone()),
        }),
        build_unpack_wrap_coins_payload(&oob_coins_wrapper, UnpackWrapCoinsPayloadOverrides),
    );
    let unpacked = engine
        .unpack_wrap_coins(
            build_unpack_wrap_coins_params(UnpackWrapCoinsParamsOverrides {
                parameters: Some(cat3),
            }),
            build_unpack_wrap_coins_payload(&packed, UnpackWrapCoinsPayloadOverrides),
        )
        .expect("packed coins unpack cleanly")
        .wrap_coins;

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
    assert_eq!(
        pack_mismatch,
        Err(MlweEnvelopePopError::ParameterSetMismatch)
    );
    assert_eq!(
        unpack_kind_err,
        Err(MlweEnvelopePopError::SecretMaterialKindMismatch {
            expected_kind: SecretMaterialKind::ProtocolWitness,
            actual_kind: SecretMaterialKind::HolderSeed,
        })
    );
    assert_eq!(
        unpack_len_err,
        Err(MlweEnvelopePopError::PackedByteLengthMismatch {
            component: MlwePackedComponent::WrapCoins,
            expected_bytes: 5_344,
            actual_bytes: 256,
        })
    );
    assert_eq!(
        unpack_oob_err,
        Err(MlweEnvelopePopError::SecretCoefficientOutOfBounds {
            polynomial_index: 0,
            coefficient_index: 0,
            max_abs_bound: TERNARY_ABS_BOUND,
        })
    );
    assert_eq!(unpacked, coins);
} // wrap_coins_sampling_packing_and_unpacking_enforce_bounds_and_round_trip

/// Covers: CR-04@v2, BRANCH-SINGLE-USE-COINS-ENCODE-REFUSAL, BRANCH-SINGLE-USE-COINS-ENCODE-SUCCESS, BRANCH-SINGLE-USE-COINS-INSPECT-REFUSAL, BRANCH-SINGLE-USE-COINS-INSPECT-SUCCESS
/// Contract: encode_single_use_wrap_coins and inspect_single_use_wrap_coins enforce parameter alignment and scope/form descriptors while borrowing unconsumed single-use custody.
/// Arrange: Cat3 wrap coins, Cat5 parameter set, IdentityScope::Asset, and IdentityScope::Entitlement.
/// Act: encode single-use coins with mismatched Cat5 params, encode under Asset, inspect under mismatched Entitlement, and inspect twice under matching Asset.
/// Assert: mismatched encode returns ParameterSetMismatch, mismatched inspect returns SingleUseWrapper(ReceiptFormMismatch) without consuming wrapper, and matching inspect recovers coins twice.
#[test]
fn single_use_wrap_coins_encode_and_non_consuming_inspect_enforce_scope_and_round_trip() {
    // Arrange
    let cat3 = MlweEnvelopeParameterSet::from_preset(MlweParameterPreset::Cat3SubgaussianFo)
        .expect("Cat3 preset valid");
    let cat5 = MlweEnvelopeParameterSet::from_preset(MlweParameterPreset::Cat5SubgaussianFo)
        .expect("Cat5 preset valid");
    let engine = build_default_mlwe_envelope_pop_engine();
    let seed = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::EntropyDraw {
            declared_byte_length: MIN_SAMPLER_SEED_BYTE_LENGTH,
        }),
        secret_bytes: Some(DEFAULT_MLWE_TEST_SEED.to_vec()),
    });
    let coins = engine
        .sample_wrap_coins(
            build_sample_wrap_coins_params(SampleWrapCoinsParamsOverrides {
                parameters: Some(cat3.clone()),
            }),
            build_sample_wrap_coins_payload(
                &seed,
                DEFAULT_MLWE_TRANSCRIPT_CONTEXT,
                SampleWrapCoinsPayloadOverrides,
            ),
        )
        .expect("valid wrap coins")
        .wrap_coins;
    let secret_form = SecretFormDescriptor::ProtocolWitness {
        declared_byte_length: cat3.wrap_coins_packed_bytes(),
    };

    // Act
    let encode_mismatch = engine.encode_single_use_wrap_coins(
        build_encode_single_use_wrap_coins_params(EncodeSingleUseWrapCoinsParamsOverrides {
            parameters: Some(cat5),
            identity_scope: Some(IdentityScope::Asset),
        }),
        build_encode_single_use_wrap_coins_payload(
            &coins,
            EncodeSingleUseWrapCoinsPayloadOverrides,
        ),
    );
    let single_use = engine
        .encode_single_use_wrap_coins(
            build_encode_single_use_wrap_coins_params(EncodeSingleUseWrapCoinsParamsOverrides {
                parameters: Some(cat3.clone()),
                identity_scope: Some(IdentityScope::Asset),
            }),
            build_encode_single_use_wrap_coins_payload(
                &coins,
                EncodeSingleUseWrapCoinsPayloadOverrides,
            ),
        )
        .expect("single-use coins encode cleanly")
        .single_use_wrap_coins;
    let inspect_wrong_scope = engine.inspect_single_use_wrap_coins(
        build_inspect_single_use_wrap_coins_params(InspectSingleUseWrapCoinsParamsOverrides {
            parameters: Some(cat3.clone()),
            identity_scope: Some(IdentityScope::Entitlement),
        }),
        build_inspect_single_use_wrap_coins_payload(
            &single_use,
            InspectSingleUseWrapCoinsPayloadOverrides,
        ),
    );
    let inspected_first = engine
        .inspect_single_use_wrap_coins(
            build_inspect_single_use_wrap_coins_params(InspectSingleUseWrapCoinsParamsOverrides {
                parameters: Some(cat3.clone()),
                identity_scope: Some(IdentityScope::Asset),
            }),
            build_inspect_single_use_wrap_coins_payload(
                &single_use,
                InspectSingleUseWrapCoinsPayloadOverrides,
            ),
        )
        .expect("first borrow inspection succeeds")
        .wrap_coins;
    let inspected_second = engine
        .inspect_single_use_wrap_coins(
            build_inspect_single_use_wrap_coins_params(InspectSingleUseWrapCoinsParamsOverrides {
                parameters: Some(cat3),
                identity_scope: Some(IdentityScope::Asset),
            }),
            build_inspect_single_use_wrap_coins_payload(
                &single_use,
                InspectSingleUseWrapCoinsPayloadOverrides,
            ),
        )
        .expect("second borrow inspection succeeds on unconsumed wrapper")
        .wrap_coins;

    // Assert
    assert_eq!(
        encode_mismatch,
        Err(MlweEnvelopePopError::ParameterSetMismatch)
    );
    assert_eq!(
        inspect_wrong_scope,
        Err(MlweEnvelopePopError::SingleUseWrapper(
            SingleUseWrapperError::ReceiptFormMismatch {
                expected_form: SingleUseFormDescriptor::EntitlementScoped { secret_form },
                actual_form: SingleUseFormDescriptor::AssetScoped { secret_form },
            }
        ))
    );
    assert_eq!(inspected_first, coins);
    assert_eq!(inspected_second, coins);
} // single_use_wrap_coins_encode_and_non_consuming_inspect_enforce_scope_and_round_trip

/// Covers: CR-04@v2, BRANCH-CREDENTIAL-E-REST-PACK-REFUSAL, BRANCH-CREDENTIAL-E-REST-PACK-SUCCESS, BRANCH-CREDENTIAL-E-REST-UNPACK-REFUSAL, BRANCH-CREDENTIAL-E-REST-UNPACK-SUCCESS
/// Contract: pack_credential_e_rest and unpack_credential_e_rest enforce e_rest_len, payload_abs_bound, DecryptedCredential classification, and non-zero hygiene, and round-trip e_rest.
/// Arrange: Cat3 preset, short 2-element e_rest, out-of-range coefficient payload_abs_bound + 1, all-zero e_rest, wrong-kind HolderSeed wrapper, and valid seeded e_rest.
/// Act: invoke pack_credential_e_rest and unpack_credential_e_rest across invalid and valid inputs.
/// Assert: invalid calls return VectorLengthMismatch, LatticeRing, and DegenerateZeroCredentialPayload; valid e_rest round-trips bit-for-bit.
#[test]
fn credential_e_rest_pack_and_unpack_enforce_bounds_and_hygiene_and_round_trip() {
    // Arrange
    let cat3 = MlweEnvelopeParameterSet::from_preset(MlweParameterPreset::Cat3SubgaussianFo)
        .expect("Cat3 preset valid");
    let engine = build_default_mlwe_envelope_pop_engine();
    let valid_e_rest = build_seeded_e_rest_vector(&cat3, DEFAULT_MLWE_TEST_SEED, 0);

    let mut oob_coeffs = vec![0_i64; 256];
    oob_coeffs[5] = i64::try_from(cat3.payload_abs_bound() + 1).expect("fits i64");
    let mut oob_e_rest = valid_e_rest.clone();
    oob_e_rest[0] = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Primary256),
        coefficients: Some(oob_coeffs),
    });

    let zero_poly = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Primary256),
        coefficients: Some(vec![0_i64; 256]),
    });
    let zero_e_rest = vec![zero_poly; cat3.e_rest_len()];
    let ring_engine = build_lattice_ring_engine(LatticeRingEngineConstructorParamsOverrides);
    let packed_all_zero = ring_engine
        .pack_secret_polynomials(
            build_pack_secret_polynomials_params(PackSecretPolynomialsParamsOverrides {
                degree: Some(CyclotomicDegree::Primary256),
                coefficient_bound: Some(cat3.payload_abs_bound()),
                material_kind: Some(SecretMaterialKind::DecryptedCredential),
            }),
            build_pack_secret_polynomials_payload(
                &zero_e_rest,
                PackSecretPolynomialsPayloadOverrides,
            ),
        )
        .expect("raw ring packer packs zero vector")
        .secret_wrapper;
    let wrong_kind_wrapper = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::HolderSeed {
            declared_byte_length: cat3.e_rest_packed_bytes(),
        }),
        secret_bytes: None,
    });

    // Act
    let short_pack = engine.pack_credential_e_rest(
        build_pack_credential_e_rest_params(PackCredentialERestParamsOverrides {
            parameters: Some(cat3.clone()),
        }),
        build_pack_credential_e_rest_payload(
            &valid_e_rest[..2],
            PackCredentialERestPayloadOverrides,
        ),
    );
    let oob_pack = engine.pack_credential_e_rest(
        build_pack_credential_e_rest_params(PackCredentialERestParamsOverrides {
            parameters: Some(cat3.clone()),
        }),
        build_pack_credential_e_rest_payload(&oob_e_rest, PackCredentialERestPayloadOverrides),
    );
    let zero_pack = engine.pack_credential_e_rest(
        build_pack_credential_e_rest_params(PackCredentialERestParamsOverrides {
            parameters: Some(cat3.clone()),
        }),
        build_pack_credential_e_rest_payload(&zero_e_rest, PackCredentialERestPayloadOverrides),
    );
    let packed = engine
        .pack_credential_e_rest(
            build_pack_credential_e_rest_params(PackCredentialERestParamsOverrides {
                parameters: Some(cat3.clone()),
            }),
            build_pack_credential_e_rest_payload(
                &valid_e_rest,
                PackCredentialERestPayloadOverrides,
            ),
        )
        .expect("valid e_rest packs")
        .credential_e_rest;

    let wrong_kind_unpack = engine.unpack_credential_e_rest(
        build_unpack_credential_e_rest_params(UnpackCredentialERestParamsOverrides {
            parameters: Some(cat3.clone()),
        }),
        build_unpack_credential_e_rest_payload(
            &wrong_kind_wrapper,
            UnpackCredentialERestPayloadOverrides,
        ),
    );
    let zero_unpack = engine.unpack_credential_e_rest(
        build_unpack_credential_e_rest_params(UnpackCredentialERestParamsOverrides {
            parameters: Some(cat3.clone()),
        }),
        build_unpack_credential_e_rest_payload(
            &packed_all_zero,
            UnpackCredentialERestPayloadOverrides,
        ),
    );
    let unpacked = engine
        .unpack_credential_e_rest(
            build_unpack_credential_e_rest_params(UnpackCredentialERestParamsOverrides {
                parameters: Some(cat3),
            }),
            build_unpack_credential_e_rest_payload(&packed, UnpackCredentialERestPayloadOverrides),
        )
        .expect("packed e_rest unpacks")
        .credential;

    // Assert
    assert_eq!(
        short_pack,
        Err(MlweEnvelopePopError::VectorLengthMismatch {
            expected_length: 44,
            actual_length: 2,
        })
    );
    assert_eq!(
        oob_pack,
        Err(MlweEnvelopePopError::LatticeRing(
            LatticeRingError::SecretCoefficientOutOfBounds {
                polynomial_index: 0,
                coefficient_index: 5,
                max_abs_bound: 8_388_607,
            }
        ))
    );
    assert_eq!(
        zero_pack,
        Err(MlweEnvelopePopError::DegenerateZeroCredentialPayload)
    );
    assert_eq!(
        wrong_kind_unpack,
        Err(MlweEnvelopePopError::LatticeRing(
            LatticeRingError::SecretMaterialKindMismatch {
                expected_kind: SecretMaterialKind::DecryptedCredential,
                actual_kind: SecretMaterialKind::HolderSeed,
            }
        ))
    );
    assert_eq!(
        zero_unpack,
        Err(MlweEnvelopePopError::DegenerateZeroCredentialPayload)
    );
    assert_eq!(unpacked.e_rest_polynomials(), valid_e_rest.as_slice());
} // credential_e_rest_pack_and_unpack_enforce_bounds_and_hygiene_and_round_trip
