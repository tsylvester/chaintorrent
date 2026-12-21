//! Unit tests proving pure-integer `sample_g` smoothing-width, syndrome, framing, collaborator-fault, and
//! base-`b` preimage reconstruction branches across small, `36`-bit (`D_{j + 1} > 2^{62}`), and non-power-of-two bases,
//! plus `complete_sample_d` / `sample_d` per-row `signed_negacyclic_inner_product` assembly and fault recovery.

#![allow(clippy::expect_used)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseCommitReceipt, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};

use crate::discrete_gaussian::{
    DiscreteGaussianEngine, DiscreteGaussianEngineConstructorParams,
    DiscreteGaussianEngineConstructorParamsOverrides, DiscreteGaussianError,
    GaussianWidthConstructorParamsOverrides, MIN_SAMPLER_SEED_BYTE_LENGTH,
    build_discrete_gaussian_engine, build_gaussian_width,
};
use crate::ntt_ring::{
    C12_CAT3_STAT_P, CT_MLWE_CAT3_NTT_P, CyclotomicDegree, E77_SET2_P, LatticeRingEngine,
    LatticeRingEngineConstructorParams, LatticeRingError,
    PrimeRingDescriptorConstructorParamsOverrides, RingPolynomialConstructorParamsOverrides,
    SeededRingPolynomialParams, SignedRingOperation, build_prime_ring_descriptor,
    build_ring_polynomial, build_seeded_ring_polynomial,
};

use super::interface::Mp12TrapdoorError;
use super::interface_ops::IMp12TrapdoorCapability;
use super::mock::{
    DEFAULT_MP12_DOMAIN_TAG, DEFAULT_MP12_TRANSCRIPT_CONTEXT, DEFAULT_MP12_TRAPDOOR_TEST_SEED,
    Mp12GadgetDescriptorConstructorParamsOverrides, Mp12OnlineSampleErrorOverrides,
    Mp12SingleUseCoinErrorOverrides, Mp12TrapdoorEngineConstructorParamsOverrides,
    RecoveredOnlineSampleInputsOverrides, build_mp12_gadget_descriptor,
    build_mp12_online_sample_error, build_mp12_perturbation, build_mp12_public_parity_matrix,
    build_mp12_single_use_coin_error, build_mp12_trapdoor_engine, build_mp12_trapdoor_secret,
    build_recovered_online_sample_inputs,
};
use super::mock_conformance_laws::eval_gadget_times_signed_vec;
use super::mock_ops::{
    SampleGParamsOverrides, SampleGPayloadOverrides, build_sample_g_params, build_sample_g_payload,
};
use super::mock_sampling_packing_ops::{
    CompleteSampleDPayloadOverrides, SampleDPayloadOverrides, build_complete_sample_d_params,
    build_complete_sample_d_payload, build_sample_d_params, build_sample_d_payload,
};
use super::test_gentrap_and_hints::FaultyGaussianCapability;
use super::test_packing::InstrumentedRingCapability;
use super::test_sampling_and_packing::{
    assert_a0_solves, assert_refused_coin, assert_refused_online,
};

/// Covers: CR-07@v2, CR-08@v2, E93, E94, BRANCH-SAMPLE-G-WIDTH-BELOW-SMOOTHING-BOUND, BRANCH-SAMPLE-G-SYNDROME-OR-BOUNDS-REFUSAL, BRANCH-SAMPLE-G-COLLABORATOR-FAILURE, BRANCH-SAMPLE-G-SUCCESS
/// Contract: sample_g enforces sigma_G^2 >= b^2 + 1, syndrome/framing bounds, and collaborator fault propagation, and solves G * z == u (mod p) across small, 36-bit (D_{j+1} > 2^62), and non-power-of-two bases.
/// Arrange: sub-smoothing width, short syndrome, wrong-ring syndrome, empty domain tag, faulty coset-scalar engine, plus valid descriptors (b=64 on 3253, b=4 on 36-bit CT_MLWE_CAT3_NTT_P where D_{j+1} > 2^62, and b=609).
/// Act: invoke sample_g across all invalid and valid parameter sets.
/// Assert: each invalid input or collaborator fault returns its exact Mp12TrapdoorError, and every valid SampleG output reconstructs u modulo p.
#[test]
fn sample_g_enforces_smoothing_syndrome_bounds_and_reconstructs_across_all_regimes() {
    // Arrange
    let ring_engine = LatticeRingEngine::new(LatticeRingEngineConstructorParams);
    let engine = build_mp12_trapdoor_engine(
        ring_engine,
        build_discrete_gaussian_engine(DiscreteGaussianEngineConstructorParamsOverrides),
        Mp12TrapdoorEngineConstructorParamsOverrides::default(),
    );
    let seed = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::HolderSeed {
            declared_byte_length: MIN_SAMPLER_SEED_BYTE_LENGTH,
        }),
        secret_bytes: Some(DEFAULT_MP12_TRAPDOOR_TEST_SEED.to_vec()),
    });
    let desc_64 =
        build_mp12_gadget_descriptor(Mp12GadgetDescriptorConstructorParamsOverrides::default());
    let width_64_ok = build_gaussian_width(GaussianWidthConstructorParamsOverrides {
        numerator: Some(65),
        denominator: Some(1),
    });
    let width_64_low = build_gaussian_width(GaussianWidthConstructorParamsOverrides {
        numerator: Some(64),
        denominator: Some(1),
    });
    let syn_64 = vec![
        build_seeded_ring_polynomial(SeededRingPolynomialParams {
            ring: desc_64.ring().clone(),
            seed: DEFAULT_MP12_TRAPDOOR_TEST_SEED,
            sample_index: 0,
        }),
        build_seeded_ring_polynomial(SeededRingPolynomialParams {
            ring: desc_64.ring().clone(),
            seed: DEFAULT_MP12_TRAPDOOR_TEST_SEED,
            sample_index: 1,
        }),
    ];
    let other_ring = build_prime_ring_descriptor(PrimeRingDescriptorConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Subring128),
        modulus: Some(C12_CAT3_STAT_P),
    });
    let wrong_ring_syn = vec![
        syn_64[0].clone(),
        build_ring_polynomial(RingPolynomialConstructorParamsOverrides {
            ring: Some(other_ring),
            coefficients: None,
        }),
    ];
    let faulty_engine = build_mp12_trapdoor_engine(
        LatticeRingEngine::new(LatticeRingEngineConstructorParams),
        FaultyGaussianCapability {
            inner: DiscreteGaussianEngine::new(DiscreteGaussianEngineConstructorParams),
            fail_vectors: false,
            fail_coset_scalars: true,
        },
        Mp12TrapdoorEngineConstructorParamsOverrides::default(),
    );

    let ring_36bit = build_prime_ring_descriptor(PrimeRingDescriptorConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Subring128),
        modulus: Some(CT_MLWE_CAT3_NTT_P),
    });
    let desc_large_denom =
        build_mp12_gadget_descriptor(Mp12GadgetDescriptorConstructorParamsOverrides {
            ring: Some(ring_36bit.clone()),
            module_rank: Some(1),
            gadget_base: Some(4),
        });
    let syn_large_denom = vec![build_seeded_ring_polynomial(SeededRingPolynomialParams {
        ring: desc_large_denom.ring().clone(),
        seed: DEFAULT_MP12_TRAPDOOR_TEST_SEED,
        sample_index: 2,
    })];
    let desc_609 = build_mp12_gadget_descriptor(Mp12GadgetDescriptorConstructorParamsOverrides {
        ring: Some(ring_36bit),
        module_rank: Some(2),
        gadget_base: Some(609),
    });
    let syn_609 = vec![
        build_seeded_ring_polynomial(SeededRingPolynomialParams {
            ring: desc_609.ring().clone(),
            seed: DEFAULT_MP12_TRAPDOOR_TEST_SEED,
            sample_index: 3,
        }),
        build_seeded_ring_polynomial(SeededRingPolynomialParams {
            ring: desc_609.ring().clone(),
            seed: DEFAULT_MP12_TRAPDOOR_TEST_SEED,
            sample_index: 4,
        }),
    ];

    let refusal_cases: [(
        crate::discrete_gaussian::GaussianWidth,
        &[crate::ntt_ring::RingPolynomial],
        &[u8],
        Mp12TrapdoorError,
    ); 4] = [
        (
            width_64_low,
            &syn_64,
            DEFAULT_MP12_DOMAIN_TAG,
            Mp12TrapdoorError::GadgetWidthBelowSmoothingBound {
                gadget_base: 64,
                width_numerator: 64,
                width_denominator: 1,
            },
        ),
        (
            width_64_ok,
            &syn_64[..1],
            DEFAULT_MP12_DOMAIN_TAG,
            Mp12TrapdoorError::SyndromeLengthMismatch {
                expected_rows: 2,
                actual_rows: 1,
            },
        ),
        (
            width_64_ok,
            &wrong_ring_syn,
            DEFAULT_MP12_DOMAIN_TAG,
            Mp12TrapdoorError::LatticeRing(LatticeRingError::RingDescriptorMismatch {
                expected_degree: CyclotomicDegree::Subring128,
                expected_modulus: E77_SET2_P,
                actual_degree: CyclotomicDegree::Subring128,
                actual_modulus: C12_CAT3_STAT_P,
            }),
        ),
        (width_64_ok, &syn_64, b"", Mp12TrapdoorError::EmptyDomainTag),
    ];

    // Act
    let refusal_outcomes: Vec<_> = refusal_cases
        .iter()
        .map(|(w, syn, tag, _)| {
            engine.sample_g(
                build_sample_g_params(SampleGParamsOverrides {
                    descriptor: Some(desc_64.clone()),
                    gadget_width: Some(*w),
                }),
                build_sample_g_payload(
                    syn,
                    &seed,
                    tag,
                    DEFAULT_MP12_TRANSCRIPT_CONTEXT,
                    SampleGPayloadOverrides,
                ),
            )
        })
        .collect();
    let res_collab = faulty_engine.sample_g(
        build_sample_g_params(SampleGParamsOverrides {
            descriptor: Some(desc_64.clone()),
            gadget_width: Some(width_64_ok),
        }),
        build_sample_g_payload(
            &syn_64,
            &seed,
            DEFAULT_MP12_DOMAIN_TAG,
            DEFAULT_MP12_TRANSCRIPT_CONTEXT,
            SampleGPayloadOverrides,
        ),
    );
    let valid_regimes = [
        (desc_64, width_64_ok, syn_64.as_slice()),
        (
            desc_large_denom,
            build_gaussian_width(GaussianWidthConstructorParamsOverrides {
                numerator: Some(5),
                denominator: Some(1),
            }),
            syn_large_denom.as_slice(),
        ),
        (
            desc_609,
            build_gaussian_width(GaussianWidthConstructorParamsOverrides {
                numerator: Some(610),
                denominator: Some(1),
            }),
            syn_609.as_slice(),
        ),
    ];
    let valid_preimages: Vec<_> = valid_regimes
        .iter()
        .map(|(desc, width, syn)| {
            engine
                .sample_g(
                    build_sample_g_params(SampleGParamsOverrides {
                        descriptor: Some(desc.clone()),
                        gadget_width: Some(*width),
                    }),
                    build_sample_g_payload(
                        syn,
                        &seed,
                        DEFAULT_MP12_DOMAIN_TAG,
                        DEFAULT_MP12_TRANSCRIPT_CONTEXT,
                        SampleGPayloadOverrides,
                    ),
                )
                .expect("valid sample_g regime succeeds")
                .gadget_preimage
        })
        .collect();

    // Assert
    for (outcome, (_, _, _, expected_err)) in refusal_outcomes.into_iter().zip(refusal_cases) {
        assert_eq!(outcome, Err(expected_err));
    }
    assert_eq!(
        res_collab,
        Err(Mp12TrapdoorError::DiscreteGaussian(
            DiscreteGaussianError::CosetCenterNumeratorMinOverflow
        ))
    );
    for (preimage, (desc, _, expected_syn)) in valid_preimages.iter().zip(valid_regimes.iter()) {
        assert_eq!(
            eval_gadget_times_signed_vec(&ring_engine, desc, preimage).as_deref(),
            Some(*expected_syn)
        );
    }
} // sample_g_enforces_smoothing_syndrome_bounds_and_reconstructs_across_all_regimes

/// Covers: CR-07@v2, CR-08@v2, E93, E94, BRANCH-ONLINE-SAMPLE-D-REFUSAL-RECOVERED@v2, BRANCH-ONLINE-SAMPLE-D-SUCCESS-COMMITTED@v2, BRANCH-SAMPLE-D-REFUSAL-RECOVERED, BRANCH-SAMPLE-D-SUCCESS-COMMITTED@v2
/// Contract: complete_sample_d and sample_d evaluate each of the 2nu rows of R_0 * z via one ILatticeRingCapability::signed_negacyclic_inner_product call (zero signed_negacyclic_mul calls) and preserve move-only perturbation and coin inputs unconsumed when signed_negacyclic_inner_product fails prior to commit.
/// Arrange: aligned (A_0, T_0, syndrome) with nu = 2 (2nu = 4), counting ring capabilities for complete_sample_d and sample_d, and ring capabilities injecting SignedArithmeticOverflow on the second signed_negacyclic_inner_product call.
/// Act: execute complete_sample_d and sample_d on counting and faulting engines, then replay recovered perturbation and coins on the reference engine.
/// Assert: both counting runs invoke signed_negacyclic_inner_product 4 times and signed_negacyclic_mul 0 times with exact A_0 preimages matching reference output, both faulty runs return exact whole errors whose source downcasts to the underlying LatticeRing error, and recovered inputs succeed with OutputEmission receipts and exact syndrome preimages.
#[test]
fn online_and_direct_sample_d_use_signed_negacyclic_inner_product_per_row_and_recover_on_inner_product_failure()
 {
    // Arrange
    let ring_engine = LatticeRingEngine::new(LatticeRingEngineConstructorParams);
    let ref_engine = build_mp12_trapdoor_engine(
        ring_engine,
        build_discrete_gaussian_engine(Default::default()),
        Default::default(),
    );
    let parity_matrix = build_mp12_public_parity_matrix(Default::default());
    let trapdoor = build_mp12_trapdoor_secret(Default::default());
    let two_nu = trapdoor.descriptor().semi_random_columns();
    let syndrome: Vec<_> = (0_u64..2)
        .map(|sample_index| {
            build_seeded_ring_polynomial(SeededRingPolynomialParams {
                ring: trapdoor.descriptor().ring().clone(),
                seed: DEFAULT_MP12_TRAPDOOR_TEST_SEED,
                sample_index,
            })
        })
        .collect();
    let complete_params = build_complete_sample_d_params(Default::default());
    let sample_d_params = build_sample_d_params(Default::default());
    let [
        (counting_online_engine, online_inner_calls, online_mul_calls),
        (counting_direct_engine, direct_inner_calls, direct_mul_calls),
        (faulty_online_engine, _, _),
        (faulty_direct_engine, _, _),
    ] = [None, None, Some(1), Some(1)].map(|fail_at| {
        let inner_calls = Arc::new(AtomicUsize::new(0));
        let mul_calls = Arc::new(AtomicUsize::new(0));
        let engine = build_mp12_trapdoor_engine(
            InstrumentedRingCapability::counting_inner_product(
                fail_at,
                Arc::clone(&inner_calls),
                Arc::clone(&mul_calls),
            ),
            build_discrete_gaussian_engine(Default::default()),
            Default::default(),
        );
        (engine, inner_calls, mul_calls)
    });
    let [
        pert_ref,
        pert_counting,
        pert_faulty,
        pert_expected_recovered,
    ] = [(); 4].map(|()| build_mp12_perturbation(Default::default()));

    // Act
    let ref_online_ok = ref_engine
        .complete_sample_d(
            complete_params,
            build_complete_sample_d_payload(
                &trapdoor,
                &syndrome,
                DEFAULT_MP12_DOMAIN_TAG,
                DEFAULT_MP12_TRANSCRIPT_CONTEXT,
                CompleteSampleDPayloadOverrides {
                    perturbation: Some(pert_ref),
                    online_coin: None,
                },
            ),
        )
        .expect("reference complete_sample_d succeeds");
    let counting_online_ok = counting_online_engine
        .complete_sample_d(
            complete_params,
            build_complete_sample_d_payload(
                &trapdoor,
                &syndrome,
                DEFAULT_MP12_DOMAIN_TAG,
                DEFAULT_MP12_TRANSCRIPT_CONTEXT,
                CompleteSampleDPayloadOverrides {
                    perturbation: Some(pert_counting),
                    online_coin: None,
                },
            ),
        )
        .expect("counting complete_sample_d succeeds");
    let counting_direct_ok = counting_direct_engine
        .sample_d(
            sample_d_params,
            build_sample_d_payload(
                &parity_matrix,
                &trapdoor,
                &syndrome,
                DEFAULT_MP12_DOMAIN_TAG,
                DEFAULT_MP12_TRANSCRIPT_CONTEXT,
                Default::default(),
            ),
        )
        .expect("counting sample_d succeeds");
    let faulty_online_res = faulty_online_engine.complete_sample_d(
        complete_params,
        build_complete_sample_d_payload(
            &trapdoor,
            &syndrome,
            DEFAULT_MP12_DOMAIN_TAG,
            DEFAULT_MP12_TRANSCRIPT_CONTEXT,
            CompleteSampleDPayloadOverrides {
                perturbation: Some(pert_faulty),
                online_coin: None,
            },
        ),
    );
    let faulty_direct_res = faulty_direct_engine.sample_d(
        sample_d_params,
        build_sample_d_payload(
            &parity_matrix,
            &trapdoor,
            &syndrome,
            DEFAULT_MP12_DOMAIN_TAG,
            DEFAULT_MP12_TRANSCRIPT_CONTEXT,
            Default::default(),
        ),
    );

    // Assert
    let expected_receipt = SingleUseCommitReceipt {
        form_descriptor: SingleUseFormDescriptor::Unscoped {
            secret_form: SecretFormDescriptor::EntropyDraw {
                declared_byte_length: MIN_SAMPLER_SEED_BYTE_LENGTH,
            },
        },
        commit_mode: SingleUseCommitMode::OutputEmission,
    };
    assert_eq!(online_inner_calls.load(Ordering::SeqCst), two_nu);
    assert_eq!(online_mul_calls.load(Ordering::SeqCst), 0);
    assert_eq!(counting_online_ok.preimage, ref_online_ok.preimage);
    assert_a0_solves(
        &ring_engine,
        &parity_matrix,
        &syndrome,
        &counting_online_ok.preimage,
    );

    assert_eq!(direct_inner_calls.load(Ordering::SeqCst), two_nu);
    assert_eq!(direct_mul_calls.load(Ordering::SeqCst), 0);
    assert_a0_solves(
        &ring_engine,
        &parity_matrix,
        &syndrome,
        &counting_direct_ok.preimage,
    );

    let expected_reason =
        Mp12TrapdoorError::LatticeRing(LatticeRingError::SignedArithmeticOverflow {
            operation: SignedRingOperation::NegacyclicInnerProduct,
            index: 3,
        });
    let expected_online_recovered =
        build_recovered_online_sample_inputs(RecoveredOnlineSampleInputsOverrides {
            perturbation: Some(pert_expected_recovered),
            online_coin: None,
        });
    let expected_online_err = build_mp12_online_sample_error(Mp12OnlineSampleErrorOverrides {
        reason: Some(expected_reason.clone()),
        unconsumed: Some(build_recovered_online_sample_inputs(Default::default())),
    });
    let recovered_online = assert_refused_online(
        faulty_online_res,
        expected_online_err,
        &expected_online_recovered,
    );
    let replayed_online = ref_engine
        .complete_sample_d(
            complete_params,
            build_complete_sample_d_payload(
                &trapdoor,
                &syndrome,
                DEFAULT_MP12_DOMAIN_TAG,
                DEFAULT_MP12_TRANSCRIPT_CONTEXT,
                CompleteSampleDPayloadOverrides {
                    perturbation: Some(recovered_online.perturbation),
                    online_coin: Some(recovered_online.online_coin),
                },
            ),
        )
        .expect("recovered online inputs replay cleanly");
    assert_eq!(replayed_online.commit_receipt, expected_receipt);
    assert_a0_solves(
        &ring_engine,
        &parity_matrix,
        &syndrome,
        &replayed_online.preimage,
    );

    let expected_direct_coin =
        build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(expected_receipt.form_descriptor),
            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SecretFormDescriptor::EntropyDraw {
                        declared_byte_length: MIN_SAMPLER_SEED_BYTE_LENGTH,
                    }),
                    secret_bytes: Some(DEFAULT_MP12_TRAPDOOR_TEST_SEED.to_vec()),
                },
            ))),
        });
    let expected_direct_err = build_mp12_single_use_coin_error(Mp12SingleUseCoinErrorOverrides {
        reason: Some(expected_reason),
        unconsumed_coin: None,
    });
    let recovered_direct_coin = assert_refused_coin(
        faulty_direct_res,
        expected_direct_err,
        &expected_direct_coin,
    );
    let replayed_direct = ref_engine
        .sample_d(
            sample_d_params,
            build_sample_d_payload(
                &parity_matrix,
                &trapdoor,
                &syndrome,
                DEFAULT_MP12_DOMAIN_TAG,
                DEFAULT_MP12_TRANSCRIPT_CONTEXT,
                SampleDPayloadOverrides {
                    sampling_coin: Some(recovered_direct_coin),
                },
            ),
        )
        .expect("recovered direct sampling_coin replays cleanly");
    assert_eq!(replayed_direct.commit_receipt, expected_receipt);
    assert_a0_solves(
        &ring_engine,
        &parity_matrix,
        &syndrome,
        &replayed_direct.preimage,
    );
} // online_and_direct_sample_d_use_signed_negacyclic_inner_product_per_row_and_recover_on_inner_product_failure
