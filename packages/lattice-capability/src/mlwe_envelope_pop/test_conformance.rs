//! Unit tests proving secret-container diagnostic redaction, `Drop` zeroization, constant-time equality,
//! [`super::MlweEnvelopePopError`] `Display`/`Error::source`, [`super::MlweEnvelopePopEngine::new`], and
//! [`super::run_mlwe_envelope_pop_conformance`] success and violation branches.

#![allow(clippy::expect_used)]

use std::error::Error;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, SecretWrapperError,
    build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};
use subtle::ConstantTimeEq;

use crate::abdlop_commitment::{
    AbdlopBindingRegime, AbdlopCommitmentEngineConstructorParamsOverrides,
    build_abdlop_commitment_engine,
};
use crate::discrete_gaussian::{
    CBD2_ABS_BOUND, DiscreteGaussianEngineConstructorParamsOverrides,
    build_discrete_gaussian_engine,
};
use crate::ntt_ring::{
    CyclotomicDegree, LatticeRingEngineConstructorParamsOverrides,
    SignedPolynomialConstructorParamsOverrides, build_lattice_ring_engine, build_signed_polynomial,
};

use super::interface::{MlweEnvelopePopEngine, MlweEnvelopePopError, MlweSecurityCategory};
use super::interface_envelope_ops::{
    DecodeEnvelopeCiphertextParams, DecodeEnvelopeCiphertextPayload,
    DecodeEnvelopeCiphertextReturn, EncodeSingleUseWrapCoinsParams,
    EncodeSingleUseWrapCoinsPayload, EncodeSingleUseWrapCoinsReturn, ExpandStreamMatrixParams,
    ExpandStreamMatrixPayload, ExpandStreamMatrixReturn, IMlweEnvelopePopCapability,
    InspectSingleUseWrapCoinsParams, InspectSingleUseWrapCoinsPayload,
    InspectSingleUseWrapCoinsReturn, MaskCredentialSingleUseParams, MaskCredentialSingleUsePayload,
    MaskCredentialSingleUseReturn, MaskCredentialStreamParams, MaskCredentialStreamPayload,
    MaskCredentialStreamReturn, PackCredentialERestParams, PackCredentialERestPayload,
    PackCredentialERestReturn, PackWrapCoinsParams, PackWrapCoinsPayload, PackWrapCoinsReturn,
    SampleWrapCoinsParams, SampleWrapCoinsPayload, SampleWrapCoinsReturn,
    UnmaskCredentialStreamParams, UnmaskCredentialStreamPayload, UnmaskCredentialStreamReturn,
    UnpackCredentialERestParams, UnpackCredentialERestPayload, UnpackCredentialERestReturn,
    UnpackWrapCoinsParams, UnpackWrapCoinsPayload, UnpackWrapCoinsReturn,
};
use super::interface_keygen_pop_ops::{
    DecodeRecipientPublicKeyParams, DecodeRecipientPublicKeyPayload,
    DecodeRecipientPublicKeyReturn, DecodeRecipientSecretKeyParams,
    DecodeRecipientSecretKeyPayload, DecodeRecipientSecretKeyReturn, ExpandRecipientMatrixParams,
    ExpandRecipientMatrixPayload, ExpandRecipientMatrixReturn, GenerateRecipientKeypairParams,
    GenerateRecipientKeypairPayload, GenerateRecipientKeypairReturn, ProveShortKeyPopParams,
    ProveShortKeyPopPayload, ProveShortKeyPopReturn, VerifyShortKeyPopParams,
    VerifyShortKeyPopPayload, VerifyShortKeyPopReturn,
};
use super::mock::{
    MlweEnvelopePopEngineConstructorParamsOverrides,
    MlweRecipientSecretKeyConstructorParamsOverrides,
    MlweSampledWrapCoinsConstructorParamsOverrides,
    MlweSingleUseMaskErrorConstructorParamsOverrides,
    MlweUnmaskedCredentialConstructorParamsOverrides, build_default_mlwe_envelope_pop_engine,
    build_mlwe_envelope_pop_engine_constructor_params, build_mlwe_recipient_secret_key,
    build_mlwe_sampled_wrap_coins, build_mlwe_single_use_mask_error,
    build_mlwe_unmasked_credential,
};
use super::mock_conformance::{
    MlweEnvelopePopConformanceCheck, MlweEnvelopePopConformanceDepsOverrides,
    MlweEnvelopePopConformanceError, MlweEnvelopePopConformanceParamsOverrides,
    MlweEnvelopePopConformancePayloadOverrides, build_mlwe_envelope_pop_conformance_deps,
    build_mlwe_envelope_pop_conformance_params, build_mlwe_envelope_pop_conformance_payload,
    run_mlwe_envelope_pop_conformance,
};
use super::test::{clear_scrubbed_observations, take_scrubbed_cleared_containers};

/// Covers: CR-04@v2, BRANCH-SECRET-CONTAINERS-REDACTED-ZEROIZED-AND-CT-EQ@v2
/// Contract: MlweRecipientSecretKey, MlweSampledWrapCoins, MlweUnmaskedCredential, and MlweSingleUseMaskError redact secrets in Debug/Display, scrub on Drop (recording cleared containers only while ARMED inside clear_*..take_* and disarming/emptying on take_*, guard Drop, or unwind), and compare in constant time.
/// Arrange: secret key, wrap coins, unmasked credential carrying marker -765432, and MlweSingleUseMaskError carrying ASCII secret "TOP_SECRET_SEED!", each paired with an equal clone and a distinct counterfactual instance on a thread with default-disarmed drop observers.
/// Act: format all 4 values with Debug and Display, evaluate ct_eq/PartialEq against equal clones and distinct counterfactuals, drop distinct counterfactuals while default-disarmed, drop containers inside an untaken guard scope and an unwinding guard scope, arm a guard to drop primary containers and drain via take_* (then drop sk_clone before guard exit), and drop remaining equal clones after guard drop.
/// Assert: formatted strings omit secret coefficients and "TOP_SECRET_SEED!", ct_eq equals true on clones and false on distinct counterfactuals, default-disarmed, post-untaken-guard-drop, post-unwind-guard-drop, post-take-in-guard, and post-guard-drop drains are empty, unwind panicked as expected, and armed Drop observations contain all three secret containers.
#[test]
fn secret_containers_and_recovery_error_redact_diagnostics_zeroize_on_drop_and_compare_ct_eq() {
    // Arrange
    let sk = build_mlwe_recipient_secret_key(
        MlweRecipientSecretKeyConstructorParamsOverrides::default(),
    );
    let sk_clone = sk.clone();
    let mut other_sb_coeffs = vec![0_i64; 256];
    other_sb_coeffs[0] = -1;
    let other_sb_poly = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Primary256),
        coefficients: Some(other_sb_coeffs),
    });
    let sk_other =
        build_mlwe_recipient_secret_key(MlweRecipientSecretKeyConstructorParamsOverrides {
            s_b_polynomials: Some(vec![other_sb_poly; sk.parameters().nu_env()]),
            ..Default::default()
        });
    let coins =
        build_mlwe_sampled_wrap_coins(MlweSampledWrapCoinsConstructorParamsOverrides::default());
    let coins_clone = coins.clone();
    let mut other_seph_coeffs = vec![0_i64; 256];
    other_seph_coeffs[0] = 1;
    other_seph_coeffs[1] = -1;
    let other_seph_poly = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Primary256),
        coefficients: Some(other_seph_coeffs),
    });
    let coins_other =
        build_mlwe_sampled_wrap_coins(MlweSampledWrapCoinsConstructorParamsOverrides {
            s_eph: Some(vec![other_seph_poly; coins.parameters().nu_env()]),
            ..Default::default()
        });
    let mut marker_coeffs = vec![0_i64; 256];
    marker_coeffs[0] = -765_432;
    let marker_poly = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Primary256),
        coefficients: Some(marker_coeffs),
    });
    let cred_params = sk.parameters().clone();
    let cred = build_mlwe_unmasked_credential(MlweUnmaskedCredentialConstructorParamsOverrides {
        parameters: Some(cred_params.clone()),
        e_rest_polynomials: Some(vec![marker_poly; cred_params.e_rest_len()]),
        credential_e_rest: None,
    });
    let cred_clone = cred.clone();
    let cred_other =
        build_mlwe_unmasked_credential(MlweUnmaskedCredentialConstructorParamsOverrides::default());
    let su_secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::EntropyDraw {
            declared_byte_length: 16,
        }),
        secret_bytes: Some(b"TOP_SECRET_SEED!".to_vec()),
    });
    let su_a = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: None,
        material: Some(SingleUseMaterial::Secret(su_secret.clone())),
    });
    let su_b = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: None,
        material: Some(SingleUseMaterial::Secret(su_secret)),
    });
    let su_other = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides::default());
    let mask_err_a = build_mlwe_single_use_mask_error(
        su_a,
        MlweSingleUseMaskErrorConstructorParamsOverrides::default(),
    );
    let mask_err_b = build_mlwe_single_use_mask_error(
        su_b,
        MlweSingleUseMaskErrorConstructorParamsOverrides::default(),
    );
    let mask_err_other = build_mlwe_single_use_mask_error(
        su_other,
        MlweSingleUseMaskErrorConstructorParamsOverrides {
            reason: Some(MlweEnvelopePopError::ZeroMatrixSeed),
        },
    );

    // Act
    let diagnostics = format!(
        "{sk:?} | {sk} | {coins:?} | {coins} | {cred:?} | {cred} | {mask_err_a:?} | {mask_err_a}"
    );
    let eq_checks = (
        bool::from(sk.ct_eq(&sk_clone)) && sk == sk_clone,
        bool::from(coins.ct_eq(&coins_clone)) && coins == coins_clone,
        bool::from(cred.ct_eq(&cred_clone)) && cred == cred_clone,
        bool::from(mask_err_a.ct_eq(&mask_err_b)) && mask_err_a == mask_err_b,
    );
    let neq_checks = (
        !bool::from(sk.ct_eq(&sk_other)) && sk != sk_other,
        !bool::from(coins.ct_eq(&coins_other)) && coins != coins_other,
        !bool::from(cred.ct_eq(&cred_other)) && cred != cred_other,
        !bool::from(mask_err_a.ct_eq(&mask_err_other)) && mask_err_a != mask_err_other,
    );
    drop((sk_other, coins_other, cred_other));
    let unarmed_before = take_scrubbed_cleared_containers();
    {
        let _untaken_guard = clear_scrubbed_observations();
        drop((sk.clone(), coins.clone()));
    }
    drop(cred.clone());
    let untaken_guard_drop = take_scrubbed_cleared_containers();
    let unwind_sk = sk.clone();
    let unwind_result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
        let _unwind_guard = clear_scrubbed_observations();
        drop(unwind_sk);
        panic!("simulated test unwind inside armed drop observation window");
    }));
    drop(coins.clone());
    let after_unwind = take_scrubbed_cleared_containers();
    let (cleared, post_take_in_guard) = {
        let _armed_guard = clear_scrubbed_observations();
        drop(sk);
        drop(coins);
        drop(cred);
        let taken = take_scrubbed_cleared_containers();
        drop(sk_clone);
        let after_take = take_scrubbed_cleared_containers();
        (taken, after_take)
    };
    drop((coins_clone, cred_clone));
    let disarmed_after = take_scrubbed_cleared_containers();

    // Assert
    assert!(!diagnostics.contains("765432"));
    assert!(!diagnostics.contains("TOP_SECRET_SEED"));
    assert_eq!(eq_checks, (true, true, true, true));
    assert_eq!(neq_checks, (true, true, true, true));
    assert!(unarmed_before.is_empty());
    assert!(untaken_guard_drop.is_empty());
    assert!(unwind_result.is_err());
    assert!(after_unwind.is_empty());
    assert!(cleared.contains(&"MlweRecipientSecretKey"));
    assert!(cleared.contains(&"MlweSampledWrapCoins"));
    assert!(cleared.contains(&"MlweUnmaskedCredential"));
    assert!(post_take_in_guard.is_empty());
    assert!(disarmed_after.is_empty());
} // secret_containers_and_recovery_error_redact_diagnostics_zeroize_on_drop_and_compare_ct_eq

/// Covers: CR-04@v2, LC-08, BRANCH-ERROR-DISPLAY-AND-SOURCE, BRANCH-ENGINE-NEW
/// Contract: MlweEnvelopePopError formats secret-free diagnostics and returns Some(inner) from Error::source on wrapped variants and None on direct variants, and MlweEnvelopePopEngine::new constructs the stateless engine.
/// Arrange: direct SecretCoefficientOutOfBounds error, wrapped SecretWrapper(ZeroDeclaredByteLength) error, and ring/gaussian/abdlop engines.
/// Act: format both errors, inspect Error::source on both, and construct MlweEnvelopePopEngine::new.
/// Assert: direct error omits secrets with source() None, wrapped error returns Some(&ZeroDeclaredByteLength), and constructed engine equals expected value.
#[test]
fn error_display_and_source_and_engine_new_behave_as_specified() {
    // Arrange
    let direct = MlweEnvelopePopError::SecretCoefficientOutOfBounds {
        polynomial_index: 2,
        coefficient_index: 9,
        max_abs_bound: CBD2_ABS_BOUND,
    };
    let inner = SecretWrapperError::ZeroDeclaredByteLength;
    let wrapped = MlweEnvelopePopError::SecretWrapper(inner);
    let ring = build_lattice_ring_engine(LatticeRingEngineConstructorParamsOverrides);
    let gauss = build_discrete_gaussian_engine(DiscreteGaussianEngineConstructorParamsOverrides);
    let abdlop = build_abdlop_commitment_engine(
        ring,
        gauss,
        AbdlopCommitmentEngineConstructorParamsOverrides::default(),
    );

    // Act
    let direct_msg = direct.to_string();
    let wrapped_msg = wrapped.to_string();
    let direct_src = direct.source();
    let wrapped_src = wrapped
        .source()
        .and_then(|src| src.downcast_ref::<SecretWrapperError>())
        .copied();
    let engine = MlweEnvelopePopEngine::new(build_mlwe_envelope_pop_engine_constructor_params(
        ring,
        gauss,
        abdlop,
        MlweEnvelopePopEngineConstructorParamsOverrides {},
    ));

    // Assert
    assert!(direct_msg.contains('2') && direct_msg.contains('9'));
    assert_eq!(wrapped_msg, inner.to_string());
    assert!(direct_src.is_none());
    assert_eq!(wrapped_src, Some(inner));
    assert_eq!(
        engine,
        MlweEnvelopePopEngine::new(build_mlwe_envelope_pop_engine_constructor_params(
            ring,
            gauss,
            abdlop,
            MlweEnvelopePopEngineConstructorParamsOverrides {},
        ))
    );
} // error_display_and_source_and_engine_new_behave_as_specified

struct NonDeterministicKeygenCapability {
    inner: MlweEnvelopePopEngine,
    call_counter: std::sync::atomic::AtomicU8,
}

impl IMlweEnvelopePopCapability for NonDeterministicKeygenCapability {
    fn expand_recipient_public_matrix(
        &self,
        params: ExpandRecipientMatrixParams,
        payload: ExpandRecipientMatrixPayload,
    ) -> ExpandRecipientMatrixReturn {
        self.inner.expand_recipient_public_matrix(params, payload)
    }

    fn generate_recipient_keypair(
        &self,
        params: GenerateRecipientKeypairParams,
        payload: GenerateRecipientKeypairPayload<'_>,
    ) -> GenerateRecipientKeypairReturn {
        let count = self
            .call_counter
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let mut altered_ctx = payload.transcript_context.to_vec();
        altered_ctx.push(count);
        self.inner.generate_recipient_keypair(
            params,
            GenerateRecipientKeypairPayload {
                keygen_seed: payload.keygen_seed,
                transcript_context: &altered_ctx,
            },
        )
    }

    fn decode_recipient_public_key(
        &self,
        params: DecodeRecipientPublicKeyParams,
        payload: DecodeRecipientPublicKeyPayload<'_>,
    ) -> DecodeRecipientPublicKeyReturn {
        self.inner.decode_recipient_public_key(params, payload)
    }

    fn decode_recipient_secret_key(
        &self,
        params: DecodeRecipientSecretKeyParams,
        payload: DecodeRecipientSecretKeyPayload<'_>,
    ) -> DecodeRecipientSecretKeyReturn {
        self.inner.decode_recipient_secret_key(params, payload)
    }

    fn prove_short_key_pop(
        &self,
        params: ProveShortKeyPopParams,
        payload: ProveShortKeyPopPayload<'_>,
    ) -> ProveShortKeyPopReturn {
        self.inner.prove_short_key_pop(params, payload)
    }

    fn verify_short_key_pop(
        &self,
        params: VerifyShortKeyPopParams,
        payload: VerifyShortKeyPopPayload<'_>,
    ) -> VerifyShortKeyPopReturn {
        self.inner.verify_short_key_pop(params, payload)
    }

    fn expand_stream_matrix(
        &self,
        params: ExpandStreamMatrixParams,
        payload: ExpandStreamMatrixPayload,
    ) -> ExpandStreamMatrixReturn {
        self.inner.expand_stream_matrix(params, payload)
    }

    fn sample_wrap_coins(
        &self,
        params: SampleWrapCoinsParams,
        payload: SampleWrapCoinsPayload<'_>,
    ) -> SampleWrapCoinsReturn {
        self.inner.sample_wrap_coins(params, payload)
    }

    fn pack_wrap_coins(
        &self,
        params: PackWrapCoinsParams,
        payload: PackWrapCoinsPayload<'_>,
    ) -> PackWrapCoinsReturn {
        self.inner.pack_wrap_coins(params, payload)
    }

    fn unpack_wrap_coins(
        &self,
        params: UnpackWrapCoinsParams,
        payload: UnpackWrapCoinsPayload<'_>,
    ) -> UnpackWrapCoinsReturn {
        self.inner.unpack_wrap_coins(params, payload)
    }

    fn encode_single_use_wrap_coins(
        &self,
        params: EncodeSingleUseWrapCoinsParams,
        payload: EncodeSingleUseWrapCoinsPayload<'_>,
    ) -> EncodeSingleUseWrapCoinsReturn {
        self.inner.encode_single_use_wrap_coins(params, payload)
    }

    fn inspect_single_use_wrap_coins(
        &self,
        params: InspectSingleUseWrapCoinsParams,
        payload: InspectSingleUseWrapCoinsPayload<'_>,
    ) -> InspectSingleUseWrapCoinsReturn {
        self.inner.inspect_single_use_wrap_coins(params, payload)
    }

    fn pack_credential_e_rest(
        &self,
        params: PackCredentialERestParams,
        payload: PackCredentialERestPayload<'_>,
    ) -> PackCredentialERestReturn {
        self.inner.pack_credential_e_rest(params, payload)
    }

    fn unpack_credential_e_rest(
        &self,
        params: UnpackCredentialERestParams,
        payload: UnpackCredentialERestPayload<'_>,
    ) -> UnpackCredentialERestReturn {
        self.inner.unpack_credential_e_rest(params, payload)
    }

    fn mask_credential_stream(
        &self,
        params: MaskCredentialStreamParams,
        payload: MaskCredentialStreamPayload<'_>,
    ) -> MaskCredentialStreamReturn {
        self.inner.mask_credential_stream(params, payload)
    }

    fn mask_credential_from_single_use_seed(
        &self,
        params: MaskCredentialSingleUseParams,
        payload: MaskCredentialSingleUsePayload<'_>,
    ) -> MaskCredentialSingleUseReturn {
        self.inner
            .mask_credential_from_single_use_seed(params, payload)
    }

    fn decode_envelope_ciphertext(
        &self,
        params: DecodeEnvelopeCiphertextParams,
        payload: DecodeEnvelopeCiphertextPayload<'_>,
    ) -> DecodeEnvelopeCiphertextReturn {
        self.inner.decode_envelope_ciphertext(params, payload)
    }

    fn unmask_credential_stream(
        &self,
        params: UnmaskCredentialStreamParams,
        payload: UnmaskCredentialStreamPayload<'_>,
    ) -> UnmaskCredentialStreamReturn {
        self.inner.unmask_credential_stream(params, payload)
    }
}

/// Covers: CR-04@v2, LC-08, BRANCH-CONFORMANCE-VIOLATION, BRANCH-CONFORMANCE-SUCCESS
/// Contract: run_mlwe_envelope_pop_conformance rejects law-violating capabilities and passes all 7 laws across Cat3 and Cat5 (Regime B and Regime A) on MlweEnvelopePopEngine.
/// Arrange: NonDeterministicKeygenCapability faulty implementation and production MlweEnvelopePopEngine with default Cat3/Cat5 Regime B/A conformance payload.
/// Act: invoke run_mlwe_envelope_pop_conformance on the faulty implementation and on MlweEnvelopePopEngine.
/// Assert: faulty capability fails with LawViolated(RecipientKeygenDeterminismAndPackingRoundTrip) and MlweEnvelopePopEngine returns Ok(cases_verified == 5).
#[test]
fn run_mlwe_envelope_pop_conformance_detects_violations_and_verifies_cat3_and_cat5_regimes() {
    // Arrange
    let real_engine = build_default_mlwe_envelope_pop_engine();
    let faulty_engine = NonDeterministicKeygenCapability {
        inner: real_engine,
        call_counter: std::sync::atomic::AtomicU8::new(0),
    };
    let params = build_mlwe_envelope_pop_conformance_params(
        MlweEnvelopePopConformanceParamsOverrides::default(),
    );
    let payload_for_faulty = build_mlwe_envelope_pop_conformance_payload(
        MlweEnvelopePopConformancePayloadOverrides::default(),
    );
    let payload_for_real = build_mlwe_envelope_pop_conformance_payload(
        MlweEnvelopePopConformancePayloadOverrides::default(),
    );

    // Act
    let faulty_deps = build_mlwe_envelope_pop_conformance_deps(
        &faulty_engine,
        MlweEnvelopePopConformanceDepsOverrides {},
    );
    let violation = run_mlwe_envelope_pop_conformance(&faulty_deps, params, payload_for_faulty);
    let real_deps = build_mlwe_envelope_pop_conformance_deps(
        &real_engine,
        MlweEnvelopePopConformanceDepsOverrides {},
    );
    let ok = run_mlwe_envelope_pop_conformance(&real_deps, params, payload_for_real);

    // Assert
    assert_eq!(
        violation,
        Err(MlweEnvelopePopConformanceError::LawViolated {
            check: MlweEnvelopePopConformanceCheck::RecipientKeygenDeterminismAndPackingRoundTrip,
            category: MlweSecurityCategory::Cat3,
            regime: AbdlopBindingRegime::CompressingRegimeB,
            sample_index: 0,
        })
    );
    assert_eq!(ok.expect("all 7 conformance laws pass").cases_verified, 5);
} // run_mlwe_envelope_pop_conformance_detects_violations_and_verifies_cat3_and_cat5_regimes
