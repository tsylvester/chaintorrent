//! Unit tests proving [`super::MlweEnvelopeParameterSet`], [`super::MlwePopRegistrationContext`], and value-object /
//! secret-container constructor validation branches.

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretMaterialKind, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};
use protocol_products::envelope_and_pop_forms::EnvelopeAlgebraIdentifier;

use crate::abdlop_commitment::{
    AbdlopModulusRingConstructorParamsOverrides, AbdlopModulusRingSource,
    AbdlopParameterSetConstructorParamsOverrides, build_abdlop_modulus_ring,
    build_abdlop_parameter_set,
};
use crate::discrete_gaussian::TERNARY_ABS_BOUND;
use crate::ntt_ring::{
    C12_CAT3_STAT_P, CT_MLWE_CAT3_NTT_P, CyclotomicDegree, E77_SET2_P, MAX_MODULE_DIMENSION,
    ModulusSplittingKind, PrimeRingDescriptorConstructorParamsOverrides,
    RingPolynomialConstructorParamsOverrides, SignedPolynomialConstructorParamsOverrides,
    build_prime_ring_descriptor, build_ring_polynomial, build_signed_polynomial,
};

use super::interface::{
    EVM_PRINCIPAL_BYTES, MAX_MLWE_NU_ENV, MAX_POP_REJECTION_TRIALS, MIN_MLWE_NU_ENV,
    MlweEnvelopeCiphertext, MlweEnvelopeParameterSet, MlweEnvelopePopError, MlwePackedComponent,
    MlweParameterPreset, MlwePopRegistrationContext, MlweRecipientPublicKey,
    MlweRecipientSecretKey, MlweSampledWrapCoins, MlweT1PopProof, MlweUnmaskedCredential,
    POP_BINDING_DIGEST_BYTES, PQ_PRINCIPAL_BYTES,
};
use super::mock::{
    MlweEnvelopeCiphertextConstructorParamsOverrides,
    MlweEnvelopeParameterSetConstructorParamsOverrides,
    MlwePopRegistrationContextConstructorParamsOverrides,
    MlweRecipientPublicKeyConstructorParamsOverrides,
    MlweRecipientSecretKeyConstructorParamsOverrides,
    MlweSampledWrapCoinsConstructorParamsOverrides, MlweT1PopProofConstructorParamsOverrides,
    MlweUnmaskedCredentialConstructorParamsOverrides,
    build_mlwe_envelope_ciphertext_constructor_params, build_mlwe_envelope_parameter_set,
    build_mlwe_envelope_parameter_set_constructor_params, build_mlwe_pop_registration_context,
    build_mlwe_pop_registration_context_constructor_params, build_mlwe_recipient_public_key,
    build_mlwe_recipient_public_key_constructor_params,
    build_mlwe_recipient_secret_key_constructor_params,
    build_mlwe_sampled_wrap_coins_constructor_params, build_mlwe_t1_pop_proof_constructor_params,
    build_mlwe_unmasked_credential_constructor_params,
};

/// Covers: CR-04@v2, LC-08, BRANCH-PARAM-RING-OR-RANK-INVALID
/// Contract: MlweEnvelopeParameterSet::try_new refuses Subring128 degree, IncompleteNttNative prime splitting, out-of-bounds nu_env, and out-of-bounds e_rest_len.
/// Arrange: Subring128 ring, Primary256 IncompleteNttNative ring, nu_env 2 and 9, and e_rest_len 0 and 257.
/// Act: invoke MlweEnvelopeParameterSet::try_new on each invalid parameter configuration.
/// Assert: returns exact PrimaryDegreeRequired, ModulusSplittingNotFiveModEight, RecipientRankOutOfBounds, and PayloadDimensionOutOfBounds errors.
#[test]
fn mlwe_parameter_set_try_new_refuses_invalid_ring_degree_splitting_rank_and_payload_dimension() {
    // Arrange
    let subring = build_prime_ring_descriptor(PrimeRingDescriptorConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Subring128),
        modulus: None,
    });
    let non_five = build_prime_ring_descriptor(PrimeRingDescriptorConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Primary256),
        modulus: Some(CT_MLWE_CAT3_NTT_P),
    });
    let subring_params = build_mlwe_envelope_parameter_set_constructor_params(
        MlweEnvelopeParameterSetConstructorParamsOverrides {
            payload_ring: Some(subring),
            ..Default::default()
        },
    );
    let non_five_params = build_mlwe_envelope_parameter_set_constructor_params(
        MlweEnvelopeParameterSetConstructorParamsOverrides {
            payload_ring: Some(non_five),
            ..Default::default()
        },
    );
    let low_nu_params = build_mlwe_envelope_parameter_set_constructor_params(
        MlweEnvelopeParameterSetConstructorParamsOverrides {
            nu_env: Some(2),
            ..Default::default()
        },
    );
    let high_nu_params = build_mlwe_envelope_parameter_set_constructor_params(
        MlweEnvelopeParameterSetConstructorParamsOverrides {
            nu_env: Some(9),
            ..Default::default()
        },
    );
    let zero_erest_params = build_mlwe_envelope_parameter_set_constructor_params(
        MlweEnvelopeParameterSetConstructorParamsOverrides {
            e_rest_len: Some(0),
            ..Default::default()
        },
    );
    let high_erest_params = build_mlwe_envelope_parameter_set_constructor_params(
        MlweEnvelopeParameterSetConstructorParamsOverrides {
            e_rest_len: Some(MAX_MODULE_DIMENSION + 1),
            ..Default::default()
        },
    );

    // Act
    let subring_res = MlweEnvelopeParameterSet::try_new(subring_params);
    let non_five_res = MlweEnvelopeParameterSet::try_new(non_five_params);
    let low_nu_res = MlweEnvelopeParameterSet::try_new(low_nu_params);
    let high_nu_res = MlweEnvelopeParameterSet::try_new(high_nu_params);
    let zero_erest_res = MlweEnvelopeParameterSet::try_new(zero_erest_params);
    let high_erest_res = MlweEnvelopeParameterSet::try_new(high_erest_params);

    // Assert
    assert_eq!(
        subring_res,
        Err(MlweEnvelopePopError::PrimaryDegreeRequired {
            actual_degree: CyclotomicDegree::Subring128,
        })
    );
    assert_eq!(
        non_five_res,
        Err(MlweEnvelopePopError::ModulusSplittingNotFiveModEight {
            modulus: CT_MLWE_CAT3_NTT_P,
            actual_kind: ModulusSplittingKind::IncompleteNttNative,
        })
    );
    assert_eq!(
        low_nu_res,
        Err(MlweEnvelopePopError::RecipientRankOutOfBounds {
            min_nu_env: MIN_MLWE_NU_ENV,
            max_nu_env: MAX_MLWE_NU_ENV,
            actual_nu_env: 2,
        })
    );
    assert_eq!(
        high_nu_res,
        Err(MlweEnvelopePopError::RecipientRankOutOfBounds {
            min_nu_env: MIN_MLWE_NU_ENV,
            max_nu_env: MAX_MLWE_NU_ENV,
            actual_nu_env: 9,
        })
    );
    assert_eq!(
        zero_erest_res,
        Err(MlweEnvelopePopError::PayloadDimensionOutOfBounds {
            min_len: 1,
            max_len: MAX_MODULE_DIMENSION,
            actual_len: 0,
        })
    );
    assert_eq!(
        high_erest_res,
        Err(MlweEnvelopePopError::PayloadDimensionOutOfBounds {
            min_len: 1,
            max_len: MAX_MODULE_DIMENSION,
            actual_len: MAX_MODULE_DIMENSION + 1,
        })
    );
} // mlwe_parameter_set_try_new_refuses_invalid_ring_degree_splitting_rank_and_payload_dimension

/// Covers: CR-04@v2, BRANCH-PARAM-ZERO-ERROR-OR-PAYLOAD-BOUND-INVALID, BRANCH-PARAM-PRODUCT-BYTE-WIDTH-OUT-OF-BOUNDS
/// Contract: MlweEnvelopeParameterSet::try_new refuses small KEM moduli, zero or wraparound payload bounds, and out-of-bounds packed product widths.
/// Arrange: tiny modulus E77_SET2_P (3253), payload_abs_bound 0 and (p-5)/16 + 1, e_rest_len 1 (960 B PayloadStreamCtPay), and (e_rest_len 5, payload_abs_bound 1) (320 B CredentialERest).
/// Act: invoke MlweEnvelopeParameterSet::try_new on each configuration.
/// Assert: returns KemModulusTooSmallForZeroError, PayloadBoundExceedsWrapFreeLimit, and PackedWidthOutsideProductBounds for PayloadStreamCtPay and CredentialERest.
#[test]
fn mlwe_parameter_set_try_new_refuses_kem_scale_payload_wraparound_and_product_width_violations() {
    // Arrange
    let tiny_ring = build_prime_ring_descriptor(PrimeRingDescriptorConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Primary256),
        modulus: Some(E77_SET2_P),
    });
    let tiny_mod_params = build_mlwe_envelope_parameter_set_constructor_params(
        MlweEnvelopeParameterSetConstructorParamsOverrides {
            payload_ring: Some(tiny_ring),
            ..Default::default()
        },
    );
    let zero_bound_params = build_mlwe_envelope_parameter_set_constructor_params(
        MlweEnvelopeParameterSetConstructorParamsOverrides {
            payload_abs_bound: Some(0),
            ..Default::default()
        },
    );
    let max_wrap_free = (C12_CAT3_STAT_P - 5) / 16;
    let wrap_bound_params = build_mlwe_envelope_parameter_set_constructor_params(
        MlweEnvelopeParameterSetConstructorParamsOverrides {
            payload_abs_bound: Some(max_wrap_free + 1),
            ..Default::default()
        },
    );
    let narrow_ctpay_params = build_mlwe_envelope_parameter_set_constructor_params(
        MlweEnvelopeParameterSetConstructorParamsOverrides {
            e_rest_len: Some(1),
            ..Default::default()
        },
    );
    let narrow_erest_params = build_mlwe_envelope_parameter_set_constructor_params(
        MlweEnvelopeParameterSetConstructorParamsOverrides {
            e_rest_len: Some(5),
            payload_abs_bound: Some(1),
            ..Default::default()
        },
    );

    // Act
    let tiny_mod_res = MlweEnvelopeParameterSet::try_new(tiny_mod_params);
    let zero_bound_res = MlweEnvelopeParameterSet::try_new(zero_bound_params);
    let wrap_bound_res = MlweEnvelopeParameterSet::try_new(wrap_bound_params);
    let narrow_ctpay_res = MlweEnvelopeParameterSet::try_new(narrow_ctpay_params);
    let narrow_erest_res = MlweEnvelopeParameterSet::try_new(narrow_erest_params);

    // Assert
    assert_eq!(
        tiny_mod_res,
        Err(MlweEnvelopePopError::KemModulusTooSmallForZeroError {
            modulus: E77_SET2_P,
            nu_env: 4,
            kem_message_scale: E77_SET2_P / 81,
            required_strict_lower_bound: 2 * (8 * 4 * 256 + 2),
        })
    );
    assert_eq!(
        zero_bound_res,
        Err(MlweEnvelopePopError::PayloadBoundExceedsWrapFreeLimit {
            modulus: 1_073_741_789,
            max_payload_abs_bound: max_wrap_free,
            actual_payload_abs_bound: 0,
        })
    );
    assert_eq!(
        wrap_bound_res,
        Err(MlweEnvelopePopError::PayloadBoundExceedsWrapFreeLimit {
            modulus: 1_073_741_789,
            max_payload_abs_bound: max_wrap_free,
            actual_payload_abs_bound: max_wrap_free + 1,
        })
    );
    assert_eq!(
        narrow_ctpay_res,
        Err(MlweEnvelopePopError::PackedWidthOutsideProductBounds {
            component: MlwePackedComponent::PayloadStreamCtPay,
            min_bytes: 4_096,
            max_bytes: 131_072,
            actual_bytes: 960,
        })
    );
    assert_eq!(
        narrow_erest_res,
        Err(MlweEnvelopePopError::PackedWidthOutsideProductBounds {
            component: MlwePackedComponent::CredentialERest,
            min_bytes: 4_096,
            max_bytes: 131_072,
            actual_bytes: 320,
        })
    );
} // mlwe_parameter_set_try_new_refuses_kem_scale_payload_wraparound_and_product_width_violations

/// Covers: CR-04@v2, LC-08, BRANCH-PARAM-POP-ABDLOP-OR-NORM-INVALID, BRANCH-PARAM-VALID-AND-PRESET
/// Contract: MlweEnvelopeParameterSet::try_new enforces CompositeCrt T1 PoP ABDLOP, norm, and trial-budget bounds and from_preset builds all 4 presets.
/// Arrange: SinglePrime pop_abdlop, pop_bound_squared below 8 * nu_env * 256, max_pop_rejection_trials 0 and 257, and all 4 MlweParameterPreset variants.
/// Act: invoke try_new on invalid PoP configurations and from_preset on all 4 closed presets.
/// Assert: invalid configurations return PopAbdlopConfigurationInvalid, PopNormBoundInvalid, and PopRejectionBudgetOutOfBounds; all 4 presets succeed.
#[test]
fn mlwe_parameter_set_enforces_pop_abdlop_norm_and_budget_invariants_and_builds_all_presets() {
    // Arrange
    let default_ring = build_prime_ring_descriptor(PrimeRingDescriptorConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Primary256),
        modulus: Some(C12_CAT3_STAT_P),
    });
    let single_prime_abdlop =
        build_abdlop_parameter_set(AbdlopParameterSetConstructorParamsOverrides {
            modulus_ring: Some(build_abdlop_modulus_ring(
                AbdlopModulusRingConstructorParamsOverrides {
                    source: Some(AbdlopModulusRingSource::SinglePrime(default_ring)),
                },
            )),
            ..Default::default()
        });
    let bad_abdlop_params = build_mlwe_envelope_parameter_set_constructor_params(
        MlweEnvelopeParameterSetConstructorParamsOverrides {
            pop_abdlop: Some(single_prime_abdlop),
            ..Default::default()
        },
    );
    let small_norm_params = build_mlwe_envelope_parameter_set_constructor_params(
        MlweEnvelopeParameterSetConstructorParamsOverrides {
            pop_bound_squared: Some(8_191),
            ..Default::default()
        },
    );
    let expected_pop_modulus = small_norm_params.pop_abdlop.modulus_ring().modulus();
    let zero_trials_params = build_mlwe_envelope_parameter_set_constructor_params(
        MlweEnvelopeParameterSetConstructorParamsOverrides {
            max_pop_rejection_trials: Some(0),
            ..Default::default()
        },
    );
    let high_trials_params = build_mlwe_envelope_parameter_set_constructor_params(
        MlweEnvelopeParameterSetConstructorParamsOverrides {
            max_pop_rejection_trials: Some(MAX_POP_REJECTION_TRIALS + 1),
            ..Default::default()
        },
    );

    // Act
    let bad_abdlop_res = MlweEnvelopeParameterSet::try_new(bad_abdlop_params);
    let small_norm_res = MlweEnvelopeParameterSet::try_new(small_norm_params);
    let zero_trials_res = MlweEnvelopeParameterSet::try_new(zero_trials_params);
    let high_trials_res = MlweEnvelopeParameterSet::try_new(high_trials_params);
    let built_presets: Vec<_> = MlweParameterPreset::ALL
        .iter()
        .map(|&p| MlweEnvelopeParameterSet::from_preset(p))
        .collect();

    // Assert
    assert_eq!(
        bad_abdlop_res,
        Err(MlweEnvelopePopError::PopAbdlopConfigurationInvalid)
    );
    assert_eq!(
        small_norm_res,
        Err(MlweEnvelopePopError::PopNormBoundInvalid {
            pop_bound_squared: 8_191,
            min_cbd2_bound_squared: 8_192,
            pop_modulus: expected_pop_modulus,
        })
    );
    assert_eq!(
        zero_trials_res,
        Err(MlweEnvelopePopError::PopRejectionBudgetOutOfBounds {
            min_trials: 1,
            max_trials: MAX_POP_REJECTION_TRIALS,
            actual_trials: 0,
        })
    );
    assert_eq!(
        high_trials_res,
        Err(MlweEnvelopePopError::PopRejectionBudgetOutOfBounds {
            min_trials: 1,
            max_trials: MAX_POP_REJECTION_TRIALS,
            actual_trials: MAX_POP_REJECTION_TRIALS + 1,
        })
    );
    for (idx, preset_res) in built_presets.into_iter().enumerate() {
        let built = preset_res.expect("closed preset builds valid MlweEnvelopeParameterSet");
        assert_eq!(
            built.security_category(),
            MlweParameterPreset::ALL[idx].security_category()
        );
        assert!(built.kem_message_scale() > 2 * built.max_kem_noise());
    }
} // mlwe_parameter_set_enforces_pop_abdlop_norm_and_budget_invariants_and_builds_all_presets

/// Covers: LC-08, BRANCH-REGISTRATION-CONTEXT-INVALID, BRANCH-REGISTRATION-CONTEXT-VALID
/// Contract: MlwePopRegistrationContext::try_new refuses non-MLWE algebras, zero digests/codes, and wrong principal widths, and frames injective statement bytes.
/// Arrange: MlKem1024Pairwise context, zero suite_id, 32-byte invalid principal width, zero signer_scheme_id, and valid 20-byte EVM and 64-byte PQ contexts.
/// Act: invoke MlwePopRegistrationContext::try_new across all invalid cases and both valid principal widths, and compute transcript_statement_bytes.
/// Assert: invalid cases return UnsupportedEnvelopeAlgebra or InvalidRegistrationContext; valid EVM and PQ contexts produce distinct non-empty statement bytes.
#[test]
fn mlwe_pop_registration_context_try_new_validates_fields_and_frames_statement_bytes() {
    // Arrange
    let pk = build_mlwe_recipient_public_key(
        MlweRecipientPublicKeyConstructorParamsOverrides::default(),
    );
    let valid_evm_params = build_mlwe_pop_registration_context_constructor_params(
        MlwePopRegistrationContextConstructorParamsOverrides::default(),
    );
    let non_mlwe = build_mlwe_pop_registration_context_constructor_params(
        MlwePopRegistrationContextConstructorParamsOverrides {
            envelope_algebra: Some(EnvelopeAlgebraIdentifier::MlKem1024Pairwise),
            ..Default::default()
        },
    );
    let zero_suite = build_mlwe_pop_registration_context_constructor_params(
        MlwePopRegistrationContextConstructorParamsOverrides {
            suite_id_bytes: Some([0_u8; POP_BINDING_DIGEST_BYTES]),
            ..Default::default()
        },
    );
    let bad_principal_len = build_mlwe_pop_registration_context_constructor_params(
        MlwePopRegistrationContextConstructorParamsOverrides {
            principal_bytes: Some(vec![0x22_u8; 32]),
            ..Default::default()
        },
    );
    let zero_scheme = build_mlwe_pop_registration_context_constructor_params(
        MlwePopRegistrationContextConstructorParamsOverrides {
            signer_scheme_id: Some(0),
            ..Default::default()
        },
    );

    let pq_ctx =
        build_mlwe_pop_registration_context(MlwePopRegistrationContextConstructorParamsOverrides {
            principal_wire_code: Some(2),
            principal_bytes: Some(vec![0x55_u8; PQ_PRINCIPAL_BYTES]),
            ..Default::default()
        });

    // Act
    let non_mlwe_res = MlwePopRegistrationContext::try_new(non_mlwe);
    let zero_suite_res = MlwePopRegistrationContext::try_new(zero_suite);
    let bad_len_res = MlwePopRegistrationContext::try_new(bad_principal_len);
    let zero_scheme_res = MlwePopRegistrationContext::try_new(zero_scheme);
    let evm_ctx = MlwePopRegistrationContext::try_new(valid_evm_params).expect("valid EVM context");
    let evm_stmt = evm_ctx.transcript_statement_bytes(&pk);
    let pq_stmt = pq_ctx.transcript_statement_bytes(&pk);

    // Assert
    assert_eq!(
        non_mlwe_res,
        Err(MlweEnvelopePopError::UnsupportedEnvelopeAlgebra {
            algebra: EnvelopeAlgebraIdentifier::MlKem1024Pairwise,
        })
    );
    assert_eq!(
        zero_suite_res,
        Err(MlweEnvelopePopError::InvalidRegistrationContext)
    );
    assert_eq!(
        bad_len_res,
        Err(MlweEnvelopePopError::InvalidRegistrationContext)
    );
    assert_eq!(
        zero_scheme_res,
        Err(MlweEnvelopePopError::InvalidRegistrationContext)
    );
    assert_eq!(evm_ctx.principal_bytes().len(), EVM_PRINCIPAL_BYTES);
    assert_eq!(pq_ctx.principal_bytes().len(), PQ_PRINCIPAL_BYTES);
    assert!(!evm_stmt.is_empty());
    assert_ne!(evm_stmt, pq_stmt);
} // mlwe_pop_registration_context_try_new_validates_fields_and_frames_statement_bytes

/// Covers: CR-04@v2, LC-08, BRANCH-VALUE-OBJECT-CONSTRUCTOR-REFUSAL, BRANCH-VALUE-OBJECT-CONSTRUCTOR-VALID
/// Contract: value-object and secret-container try_new constructors refuse zero seeds, mismatched dimensions/kinds/widths, out-of-range secrets, and all-zero payloads, and admit valid inputs.
/// Arrange: valid constructor params for PublicKey, SecretKey, SampledWrapCoins, T1PopProof, EnvelopeCiphertext, and UnmaskedCredential alongside corrupted variants.
/// Act: invoke try_new on corrupted and valid constructor params across all 6 value/secret types.
/// Assert: corrupted inputs return exact typed errors and valid inputs return Ok preserving dimensions and getters.
#[test]
fn value_object_and_secret_container_try_new_enforce_bounds_and_hygiene() {
    // Arrange
    let default_params = build_mlwe_envelope_parameter_set(
        MlweEnvelopeParameterSetConstructorParamsOverrides::default(),
    );
    let zero_seed_pk = build_mlwe_recipient_public_key_constructor_params(
        MlweRecipientPublicKeyConstructorParamsOverrides {
            matrix_seed_b: Some([0_u8; 32]),
            ..Default::default()
        },
    );

    let wrong_kind_sk = build_mlwe_recipient_secret_key_constructor_params(
        MlweRecipientSecretKeyConstructorParamsOverrides {
            short_secret_s_b: Some(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SecretFormDescriptor::HolderSeed {
                        declared_byte_length: default_params.secret_key_packed_bytes(),
                    }),
                    secret_bytes: None,
                },
            )),
            ..Default::default()
        },
    );

    let mut bad_ternary = vec![0_i64; 256];
    bad_ternary[2] = 2;
    let bad_s_eph_poly = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Primary256),
        coefficients: Some(bad_ternary),
    });
    let oob_coins = build_mlwe_sampled_wrap_coins_constructor_params(
        MlweSampledWrapCoinsConstructorParamsOverrides {
            s_eph: Some(vec![bad_s_eph_poly; default_params.nu_env()]),
            ..Default::default()
        },
    );

    let valid_proof_params = build_mlwe_t1_pop_proof_constructor_params(
        MlweT1PopProofConstructorParamsOverrides::default(),
    );
    let short_proof =
        build_mlwe_t1_pop_proof_constructor_params(MlweT1PopProofConstructorParamsOverrides {
            t1_pop_proof_bytes: Some(vec![1_u8; 512]),
            ..Default::default()
        });

    let zero_ring_poly = build_ring_polynomial(RingPolynomialConstructorParamsOverrides {
        ring: Some(default_params.payload_ring().clone()),
        coefficients: Some(vec![0_u64; 256]),
    });
    let zero_ct = build_mlwe_envelope_ciphertext_constructor_params(
        MlweEnvelopeCiphertextConstructorParamsOverrides {
            ct_pay_polynomials: Some(vec![zero_ring_poly; default_params.e_rest_len()]),
            ..Default::default()
        },
    );

    let zero_signed = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Primary256),
        coefficients: Some(vec![0_i64; 256]),
    });
    let zero_cred = build_mlwe_unmasked_credential_constructor_params(
        MlweUnmaskedCredentialConstructorParamsOverrides {
            e_rest_polynomials: Some(vec![zero_signed; default_params.e_rest_len()]),
            ..Default::default()
        },
    );

    let valid_pk_params = build_mlwe_recipient_public_key_constructor_params(
        MlweRecipientPublicKeyConstructorParamsOverrides::default(),
    );
    let valid_sk_params = build_mlwe_recipient_secret_key_constructor_params(
        MlweRecipientSecretKeyConstructorParamsOverrides::default(),
    );
    let valid_coins_params = build_mlwe_sampled_wrap_coins_constructor_params(
        MlweSampledWrapCoinsConstructorParamsOverrides::default(),
    );
    let valid_ct_params = build_mlwe_envelope_ciphertext_constructor_params(
        MlweEnvelopeCiphertextConstructorParamsOverrides::default(),
    );
    let valid_cred_params = build_mlwe_unmasked_credential_constructor_params(
        MlweUnmaskedCredentialConstructorParamsOverrides::default(),
    );

    // Act
    let pk_err = MlweRecipientPublicKey::try_new(zero_seed_pk);
    let sk_err = MlweRecipientSecretKey::try_new(wrong_kind_sk);
    let coins_err = MlweSampledWrapCoins::try_new(oob_coins);
    let proof_err = MlweT1PopProof::try_new(short_proof);
    let ct_err = MlweEnvelopeCiphertext::try_new(zero_ct);
    let cred_err = MlweUnmaskedCredential::try_new(zero_cred);

    let pk_ok = MlweRecipientPublicKey::try_new(valid_pk_params).expect("valid pk");
    let sk_ok = MlweRecipientSecretKey::try_new(valid_sk_params).expect("valid sk");
    let coins_ok = MlweSampledWrapCoins::try_new(valid_coins_params).expect("valid coins");
    let proof_ok = MlweT1PopProof::try_new(valid_proof_params).expect("valid proof");
    let ct_ok = MlweEnvelopeCiphertext::try_new(valid_ct_params).expect("valid ct");
    let cred_ok = MlweUnmaskedCredential::try_new(valid_cred_params).expect("valid cred");

    // Assert
    assert_eq!(pk_err, Err(MlweEnvelopePopError::ZeroMatrixSeed));
    assert_eq!(
        sk_err,
        Err(MlweEnvelopePopError::SecretMaterialKindMismatch {
            expected_kind: SecretMaterialKind::RecipientEnvelopeSecret,
            actual_kind: SecretMaterialKind::HolderSeed,
        })
    );
    assert_eq!(
        coins_err,
        Err(MlweEnvelopePopError::SecretCoefficientOutOfBounds {
            polynomial_index: 0,
            coefficient_index: 2,
            max_abs_bound: TERNARY_ABS_BOUND,
        })
    );
    assert_eq!(
        proof_err,
        Err(MlweEnvelopePopError::InvalidPopProofEncoding)
    );
    assert_eq!(ct_err, Err(MlweEnvelopePopError::DegenerateZeroCiphertext));
    assert_eq!(
        cred_err,
        Err(MlweEnvelopePopError::DegenerateZeroCredentialPayload)
    );
    assert_eq!(pk_ok.t_b_polynomials().len(), 4);
    assert_eq!(sk_ok.s_b_polynomials().len(), 4);
    assert_eq!(coins_ok.s_eph().len(), 4);
    assert!(!proof_ok.t1_pop_proof_bytes().is_empty());
    assert_eq!(ct_ok.u_kem().len(), 4);
    assert_eq!(cred_ok.e_rest_polynomials().len(), 44);
} // value_object_and_secret_container_try_new_enforce_bounds_and_hygiene
