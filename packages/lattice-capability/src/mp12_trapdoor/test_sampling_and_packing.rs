//! Unit tests proving offline `sample_perturbation`, online `complete_sample_d`, single-call `sample_d` and
//! `sample_d_extended`, and single-use coin and perturbation move-recovery branches.

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseCommitMode, SingleUseCommitParamsOverrides,
    SingleUseCommitReceipt, SingleUseFormDescriptor, SingleUseMaterial, SingleUsePayloadKind,
    SingleUseWrapperConstructorParamsOverrides, SingleUseWrapperError,
    build_public_single_use_wrapper, build_single_use_commit_params, build_single_use_wrapper,
};

use crate::discrete_gaussian::{
    DiscreteGaussianEngineConstructorParamsOverrides, GaussianWidthConstructorParamsOverrides,
    MIN_SAMPLER_SEED_BYTE_LENGTH, build_discrete_gaussian_engine, build_gaussian_width,
};
use crate::ntt_ring::{
    LatticeRingEngine, LatticeRingEngineConstructorParams, SeededRingPolynomialParams,
    build_seeded_ring_polynomial,
};

use super::interface::Mp12TrapdoorError;
use super::interface_ops::IMp12TrapdoorCapability;
use super::mock::{
    DEFAULT_MP12_DOMAIN_TAG, DEFAULT_MP12_TRANSCRIPT_CONTEXT, DEFAULT_MP12_TRAPDOOR_TEST_SEED,
    Mp12OnlineSampleErrorOverrides, Mp12PerturbationConstructorParamsOverrides,
    Mp12PublicParityMatrixConstructorParamsOverrides, Mp12SingleUseCoinErrorOverrides,
    Mp12TrapdoorEngineConstructorParamsOverrides, Mp12TrapdoorSecretConstructorParamsOverrides,
    RecoveredOnlineSampleInputsOverrides, build_mp12_erased_rz_hint_bundle,
    build_mp12_online_sample_error, build_mp12_perturbation, build_mp12_public_parity_matrix,
    build_mp12_single_use_coin_error, build_mp12_trapdoor_engine, build_mp12_trapdoor_secret,
    build_recovered_online_sample_inputs,
};
use super::mock_conformance_laws::{eval_a0_times_signed_vec, eval_extended_times_signed_vec};
use super::mock_sampling_packing_ops::{
    CompleteSampleDParamsOverrides, CompleteSampleDPayloadOverrides,
    SampleDExtendedParamsOverrides, SampleDExtendedPayloadOverrides, SampleDParamsOverrides,
    SampleDPayloadOverrides, SamplePerturbationParamsOverrides, SamplePerturbationPayloadOverrides,
    build_complete_sample_d_params, build_complete_sample_d_payload,
    build_sample_d_extended_params, build_sample_d_extended_payload, build_sample_d_params,
    build_sample_d_payload, build_sample_perturbation_params, build_sample_perturbation_payload,
};

/// Covers: CR-07@v2, CR-08, E93, E94, BRANCH-PERTURBATION-COIN-OR-INPUT-REFUSAL-RECOVERED, BRANCH-PERTURBATION-SUCCESS-COMMITTED, BRANCH-ONLINE-SAMPLE-D-REFUSAL-RECOVERED, BRANCH-ONLINE-SAMPLE-D-SUCCESS-COMMITTED, BRANCH-SAMPLE-D-REFUSAL-RECOVERED, BRANCH-SAMPLE-D-SUCCESS-COMMITTED, BRANCH-SAMPLE-D-EXTENDED-SUCCESS-COMMITTED
/// Contract: sample_perturbation, complete_sample_d, sample_d, and sample_d_extended preserve move-only coins/perturbations on any pre-effect refusal (including Cholesky positivity failure) and commit under OutputEmission while solving A_0 * a == u and A * a_ext == u (mod p) on success.
/// Arrange: aligned (A_0, T_0, A_1, syndrome), public non-secret coin, Cholesky-failing target width (s = 67 > sqrt(65^2 + 16) on nonzero R_0), short syndromes, 1-column A_1, and valid target width.
/// Act: exercise refusal + move recovery on sample_perturbation, complete_sample_d, sample_d, and sample_d_extended, then reuse the recovered coins and perturbation on valid inputs.
/// Assert: every refusal returns its exact whole error and preserves move-only inputs unconsumed, and every recovered execution emits OutputEmission receipts and exact A_0 / [A_0 | A_1] syndrome preimages.
#[test]
fn single_use_perturbation_and_sample_d_recover_on_pre_effect_refusal_and_commit_on_success() {
    // Arrange
    let ring_engine = LatticeRingEngine::new(LatticeRingEngineConstructorParams);
    let engine = build_mp12_trapdoor_engine(
        ring_engine,
        build_discrete_gaussian_engine(DiscreteGaussianEngineConstructorParamsOverrides),
        Mp12TrapdoorEngineConstructorParamsOverrides::default(),
    );
    let parity_matrix = build_mp12_public_parity_matrix(
        Mp12PublicParityMatrixConstructorParamsOverrides::default(),
    );
    let trapdoor =
        build_mp12_trapdoor_secret(Mp12TrapdoorSecretConstructorParamsOverrides::default());
    let hint = build_mp12_erased_rz_hint_bundle(Default::default());
    let valid_pert_params =
        build_sample_perturbation_params(SamplePerturbationParamsOverrides::default());
    let gadget_width = valid_pert_params.gadget_width;
    let valid_target_width = valid_pert_params.target_width;
    let cholesky_fail_target_width =
        build_gaussian_width(GaussianWidthConstructorParamsOverrides {
            numerator: Some(67),
            denominator: Some(1),
        });
    let syndrome = vec![
        build_seeded_ring_polynomial(SeededRingPolynomialParams {
            ring: trapdoor.descriptor().ring().clone(),
            seed: DEFAULT_MP12_TRAPDOOR_TEST_SEED,
            sample_index: 0,
        }),
        build_seeded_ring_polynomial(SeededRingPolynomialParams {
            ring: trapdoor.descriptor().ring().clone(),
            seed: DEFAULT_MP12_TRAPDOOR_TEST_SEED,
            sample_index: 1,
        }),
    ];

    let coin_secret_form = SecretFormDescriptor::EntropyDraw {
        declared_byte_length: MIN_SAMPLER_SEED_BYTE_LENGTH,
    };
    let coin_form = SingleUseFormDescriptor::Unscoped {
        secret_form: coin_secret_form,
    };
    let [
        expected_chol_coin,
        expected_online_coin,
        expected_direct_coin,
        expected_ext_coin,
    ] = [0_u8, 1_u8, 2_u8, 3_u8].map(|_| {
        build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(coin_form),
            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(coin_secret_form),
                    secret_bytes: Some(DEFAULT_MP12_TRAPDOOR_TEST_SEED.to_vec()),
                },
            ))),
        })
    });
    let expected_receipt = SingleUseCommitReceipt {
        form_descriptor: coin_form,
        commit_mode: SingleUseCommitMode::OutputEmission,
    };
    let public_coin_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::SignedIntent,
        declared_byte_length: 32,
    };
    let [
        public_coin_input,
        expected_pub_err_coin,
        expected_recovered_pub_coin,
    ] = [0_u8, 1_u8, 2_u8].map(|_| {
        build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(public_coin_form),
            material: Some(SingleUseMaterial::Public(vec![0xCC_u8; 32])),
        })
    });
    let complete_params = build_complete_sample_d_params(CompleteSampleDParamsOverrides);
    let sample_d_params = build_sample_d_params(SampleDParamsOverrides {
        gadget_width: Some(gadget_width),
        target_width: Some(valid_target_width),
    });
    let sample_d_ext_params = build_sample_d_extended_params(SampleDExtendedParamsOverrides {
        gadget_width: Some(gadget_width),
        target_width: Some(valid_target_width),
    });
    let chol_fail_pert_params =
        build_sample_perturbation_params(SamplePerturbationParamsOverrides {
            gadget_width: Some(gadget_width),
            target_width: Some(cholesky_fail_target_width),
        });

    // Act
    let pub_coin_res = engine.sample_perturbation(
        valid_pert_params,
        build_sample_perturbation_payload(
            &parity_matrix,
            &trapdoor,
            DEFAULT_MP12_DOMAIN_TAG,
            DEFAULT_MP12_TRANSCRIPT_CONTEXT,
            SamplePerturbationPayloadOverrides {
                perturbation_coin: Some(public_coin_input),
            },
        ),
    );
    let chol_res = engine.sample_perturbation(
        chol_fail_pert_params,
        build_sample_perturbation_payload(
            &parity_matrix,
            &trapdoor,
            DEFAULT_MP12_DOMAIN_TAG,
            DEFAULT_MP12_TRANSCRIPT_CONTEXT,
            SamplePerturbationPayloadOverrides::default(),
        ),
    );
    let chol_for_reuse = engine
        .sample_perturbation(
            chol_fail_pert_params,
            build_sample_perturbation_payload(
                &parity_matrix,
                &trapdoor,
                DEFAULT_MP12_DOMAIN_TAG,
                DEFAULT_MP12_TRANSCRIPT_CONTEXT,
                SamplePerturbationPayloadOverrides::default(),
            ),
        )
        .expect_err("s=67 fails Schur-complement Cholesky on nonzero R_0");
    let pert_ok = engine
        .sample_perturbation(
            valid_pert_params,
            build_sample_perturbation_payload(
                &parity_matrix,
                &trapdoor,
                DEFAULT_MP12_DOMAIN_TAG,
                DEFAULT_MP12_TRANSCRIPT_CONTEXT,
                SamplePerturbationPayloadOverrides {
                    perturbation_coin: Some(chol_for_reuse.into_unconsumed_coin()),
                },
            ),
        )
        .expect("recovered perturbation_coin succeeds with valid target_width");

    let online_res = engine.complete_sample_d(
        complete_params,
        build_complete_sample_d_payload(
            &trapdoor,
            &syndrome[..1],
            DEFAULT_MP12_DOMAIN_TAG,
            DEFAULT_MP12_TRANSCRIPT_CONTEXT,
            CompleteSampleDPayloadOverrides::default(),
        ),
    );
    let online_for_reuse = engine
        .complete_sample_d(
            complete_params,
            build_complete_sample_d_payload(
                &trapdoor,
                &syndrome[..1],
                DEFAULT_MP12_DOMAIN_TAG,
                DEFAULT_MP12_TRANSCRIPT_CONTEXT,
                CompleteSampleDPayloadOverrides {
                    perturbation: Some(pert_ok.perturbation),
                    online_coin: None,
                },
            ),
        )
        .expect_err("short syndrome refuses online completion");
    let recovered_for_reuse = online_for_reuse.into_unconsumed();
    let completed_ok = engine
        .complete_sample_d(
            complete_params,
            build_complete_sample_d_payload(
                &trapdoor,
                &syndrome,
                DEFAULT_MP12_DOMAIN_TAG,
                DEFAULT_MP12_TRANSCRIPT_CONTEXT,
                CompleteSampleDPayloadOverrides {
                    perturbation: Some(recovered_for_reuse.perturbation),
                    online_coin: Some(recovered_for_reuse.online_coin),
                },
            ),
        )
        .expect("recovered perturbation and online_coin complete SampleD");

    let direct_bad_res = engine.sample_d(
        sample_d_params,
        build_sample_d_payload(
            &parity_matrix,
            &trapdoor,
            &syndrome[..1],
            DEFAULT_MP12_DOMAIN_TAG,
            DEFAULT_MP12_TRANSCRIPT_CONTEXT,
            SampleDPayloadOverrides::default(),
        ),
    );
    let direct_ok = engine
        .sample_d(
            sample_d_params,
            build_sample_d_payload(
                &parity_matrix,
                &trapdoor,
                &syndrome,
                DEFAULT_MP12_DOMAIN_TAG,
                DEFAULT_MP12_TRANSCRIPT_CONTEXT,
                SampleDPayloadOverrides::default(),
            ),
        )
        .expect("sample_d succeeds");

    let ext_bad_res = engine.sample_d_extended(
        sample_d_ext_params,
        build_sample_d_extended_payload(
            &parity_matrix,
            &trapdoor,
            &hint.a1_columns()[..1],
            &syndrome,
            DEFAULT_MP12_DOMAIN_TAG,
            DEFAULT_MP12_TRANSCRIPT_CONTEXT,
            SampleDExtendedPayloadOverrides::default(),
        ),
    );
    let ext_ok = engine
        .sample_d_extended(
            sample_d_ext_params,
            build_sample_d_extended_payload(
                &parity_matrix,
                &trapdoor,
                hint.a1_columns(),
                &syndrome,
                DEFAULT_MP12_DOMAIN_TAG,
                DEFAULT_MP12_TRANSCRIPT_CONTEXT,
                SampleDExtendedPayloadOverrides::default(),
            ),
        )
        .expect("sample_d_extended succeeds");

    // Assert
    let expected_pub_coin_err = build_mp12_single_use_coin_error(Mp12SingleUseCoinErrorOverrides {
        reason: Some(Mp12TrapdoorError::SingleUseWrapper(
            SingleUseWrapperError::PayloadKindMismatch {
                expected_kind: SingleUsePayloadKind::Secret,
                actual_kind: SingleUsePayloadKind::Public,
            },
        )),
        unconsumed_coin: Some(expected_pub_err_coin),
    });
    assert_eq!(pub_coin_res, Err(expected_pub_coin_err));
    let recovered_pub_coin = pub_coin_res
        .expect_err("checked Err")
        .into_unconsumed_coin();
    assert_eq!(recovered_pub_coin, expected_recovered_pub_coin);
    assert_eq!(
        recovered_pub_coin.commit(build_single_use_commit_params(
            SingleUseCommitParamsOverrides {
                mode: Some(SingleUseCommitMode::OutputEmission),
            }
        )),
        Ok(SingleUseCommitReceipt {
            form_descriptor: public_coin_form,
            commit_mode: SingleUseCommitMode::OutputEmission,
        })
    );

    let expected_chol_err = build_mp12_single_use_coin_error(Mp12SingleUseCoinErrorOverrides {
        reason: Some(Mp12TrapdoorError::TargetWidthBelowSmoothingBound {
            target_numerator: 67,
            target_denominator: 1,
            gadget_numerator: 65,
            gadget_denominator: 1,
            slot_index: Some(0),
            pivot_row: Some(0),
        }),
        unconsumed_coin: None,
    });
    assert_eq!(chol_res, Err(expected_chol_err));
    assert_eq!(
        chol_res.expect_err("checked Err").into_unconsumed_coin(),
        expected_chol_coin
    );

    let expected_syn_err = Mp12TrapdoorError::SyndromeLengthMismatch {
        expected_rows: 2,
        actual_rows: 1,
    };
    let expected_online_err = build_mp12_online_sample_error(Mp12OnlineSampleErrorOverrides {
        reason: Some(expected_syn_err.clone()),
        unconsumed: None,
    });
    assert_eq!(online_res, Err(expected_online_err));
    assert_eq!(
        online_res.expect_err("checked Err").into_unconsumed(),
        build_recovered_online_sample_inputs(RecoveredOnlineSampleInputsOverrides {
            perturbation: Some(build_mp12_perturbation(
                Mp12PerturbationConstructorParamsOverrides::default()
            )),
            online_coin: Some(expected_online_coin),
        })
    );

    let expected_direct_err = build_mp12_single_use_coin_error(Mp12SingleUseCoinErrorOverrides {
        reason: Some(expected_syn_err),
        unconsumed_coin: None,
    });
    assert_eq!(direct_bad_res, Err(expected_direct_err));
    assert_eq!(
        direct_bad_res
            .expect_err("checked Err")
            .into_unconsumed_coin(),
        expected_direct_coin
    );

    let expected_ext_err = build_mp12_single_use_coin_error(Mp12SingleUseCoinErrorOverrides {
        reason: Some(Mp12TrapdoorError::MatrixColumnCountMismatch {
            row_index: 0,
            expected_columns: 2,
            actual_columns: 1,
        }),
        unconsumed_coin: None,
    });
    assert_eq!(ext_bad_res, Err(expected_ext_err));
    assert_eq!(
        ext_bad_res.expect_err("checked Err").into_unconsumed_coin(),
        expected_ext_coin
    );

    for receipt in [
        pert_ok.commit_receipt,
        completed_ok.commit_receipt,
        direct_ok.commit_receipt,
        ext_ok.commit_receipt,
    ] {
        assert_eq!(receipt, expected_receipt);
    }
    assert_eq!(
        eval_a0_times_signed_vec(&ring_engine, &parity_matrix, &completed_ok.preimage).as_deref(),
        Some(syndrome.as_slice())
    );
    assert_eq!(
        eval_a0_times_signed_vec(&ring_engine, &parity_matrix, &direct_ok.preimage).as_deref(),
        Some(syndrome.as_slice())
    );
    assert_eq!(
        eval_extended_times_signed_vec(
            &ring_engine,
            &parity_matrix,
            hint.a1_columns(),
            &ext_ok.extended_preimage
        )
        .as_deref(),
        Some(syndrome.as_slice())
    );
} // single_use_perturbation_and_sample_d_recover_on_pre_effect_refusal_and_commit_on_success
