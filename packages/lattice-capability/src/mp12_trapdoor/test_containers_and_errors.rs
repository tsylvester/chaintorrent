//! Unit tests proving `Mp12TrapdoorSecret` and `Mp12Perturbation` constructors, zeroization, redaction,
//! constant-time equality, and `Mp12TrapdoorError` / move-recovery error contracts.

#![allow(clippy::expect_used)]

use std::error::Error;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, SecretWrapperError,
    build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseCommitParamsOverrides, SingleUseFormDescriptor,
    SingleUseMaterial, SingleUsePayloadKind, SingleUseWrapperConstructorParamsOverrides,
    SingleUseWrapperError, build_single_use_commit_params, build_single_use_wrapper,
};
use subtle::ConstantTimeEq;

use crate::discrete_gaussian::{
    DiscreteGaussianError, GaussianWidthConstructorParamsOverrides, MIN_SAMPLER_SEED_BYTE_LENGTH,
    build_gaussian_width,
};
use crate::ntt_ring::{
    C12_CAT3_STAT_P, CyclotomicDegree, E77_SET2_P, LatticeRingError,
    PrimeRingDescriptorConstructorParamsOverrides, RingPolynomialConstructorParamsOverrides,
    SignedPolynomialConstructorParamsOverrides, build_prime_ring_descriptor, build_ring_polynomial,
    build_signed_polynomial,
};

use super::interface::{
    MAX_TRAPDOOR_COEFF_ABS_BOUND, Mp12OnlineSampleError, Mp12Perturbation, Mp12SingleUseCoinError,
    Mp12TrapdoorDistribution, Mp12TrapdoorError, Mp12TrapdoorSecret,
};
use super::mock::{
    DEFAULT_MP12_TRAPDOOR_TEST_SEED, Mp12OnlineSampleErrorOverrides,
    Mp12PerturbationConstructorParamsOverrides, Mp12SingleUseCoinErrorOverrides,
    Mp12TrapdoorSecretConstructorParamsOverrides, build_mp12_online_sample_error,
    build_mp12_perturbation, build_mp12_perturbation_constructor_params,
    build_mp12_single_use_coin_error, build_mp12_trapdoor_secret,
    build_mp12_trapdoor_secret_constructor_params,
};
use super::test::{
    PerturbationScrubSnapshot, arm_container_scrub_observations, is_container_scrub_armed,
    recorded_perturbation_snapshot_count, recorded_trapdoor_snapshot_count,
};

/// Covers: CR-07@v2, CR-08@v2, E93, E94, BRANCH-TRAPDOOR-SECRET-SHAPE-OR-DEGREE-MISMATCH, BRANCH-TRAPDOOR-SECRET-DIST-BOUND-EXCEEDS-MAXIMUM, BRANCH-TRAPDOOR-SECRET-COEFF-OUT-OF-BOUNDS, BRANCH-TRAPDOOR-SECRET-VALID
/// Contract: Mp12TrapdoorSecret::try_new validates 2nu x w shape, degree, distribution tail ceiling <= 16_384, and constant-time lowest out-of-bounds coefficient index.
/// Arrange: valid T_0 params alongside missing row, missing column, wrong degree, over-wide Gaussian (width 1000 -> tailcut 20_000 > 16_384), and ternary violations at (1, 2, 5) and (3, 0, 1).
/// Act: invoke Mp12TrapdoorSecret::try_new across all invalid and valid parameter sets.
/// Assert: each invalid input returns its exact secret-free Mp12TrapdoorError (reporting lowest offending index (1, 2, 5)), and valid T_0 computes positive max_slot_s1_squared_q30.
#[test]
fn trapdoor_secret_try_new_enforces_shapes_tail_ceiling_and_lowest_violation_index() {
    // Arrange
    let two_nu = 4_usize;
    let w = 4_usize;
    let zero_poly = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Subring128),
        coefficients: Some(vec![0_i64; 128]),
    });
    let wrong_deg_poly = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Primary256),
        coefficients: None,
    });
    let wide_w = build_gaussian_width(GaussianWidthConstructorParamsOverrides {
        numerator: Some(1_000),
        denominator: Some(1),
    });
    let mut c1 = vec![0_i64; 128];
    c1[5] = -3;
    let mut c2 = vec![0_i64; 128];
    c2[1] = 7;
    let bad_poly_1 = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Subring128),
        coefficients: Some(c1),
    });
    let bad_poly_2 = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Subring128),
        coefficients: Some(c2),
    });

    let bad_rows = build_mp12_trapdoor_secret_constructor_params(
        Mp12TrapdoorSecretConstructorParamsOverrides {
            distribution: Some(Mp12TrapdoorDistribution::UniformTernary),
            r0_rows: Some(vec![vec![zero_poly.clone(); w]; two_nu - 1]),
            ..Default::default()
        },
    );
    let bad_cols = build_mp12_trapdoor_secret_constructor_params(
        Mp12TrapdoorSecretConstructorParamsOverrides {
            distribution: Some(Mp12TrapdoorDistribution::UniformTernary),
            r0_rows: Some(vec![
                vec![zero_poly.clone(); w],
                vec![zero_poly.clone(); w],
                vec![zero_poly.clone(); w - 1],
                vec![zero_poly.clone(); w],
            ]),
            ..Default::default()
        },
    );
    let bad_deg = build_mp12_trapdoor_secret_constructor_params(
        Mp12TrapdoorSecretConstructorParamsOverrides {
            distribution: Some(Mp12TrapdoorDistribution::UniformTernary),
            r0_rows: Some(vec![
                vec![
                    zero_poly.clone(),
                    wrong_deg_poly,
                    zero_poly.clone(),
                    zero_poly.clone(),
                ],
                vec![zero_poly.clone(); w],
                vec![zero_poly.clone(); w],
                vec![zero_poly.clone(); w],
            ]),
            ..Default::default()
        },
    );
    let over_dist = build_mp12_trapdoor_secret_constructor_params(
        Mp12TrapdoorSecretConstructorParamsOverrides {
            distribution: Some(Mp12TrapdoorDistribution::ZeroCenteredGaussian { width: wide_w }),
            ..Default::default()
        },
    );
    let two_bad_coeffs = build_mp12_trapdoor_secret_constructor_params(
        Mp12TrapdoorSecretConstructorParamsOverrides {
            distribution: Some(Mp12TrapdoorDistribution::UniformTernary),
            r0_rows: Some(vec![
                vec![zero_poly.clone(); w],
                vec![
                    zero_poly.clone(),
                    zero_poly.clone(),
                    bad_poly_1,
                    zero_poly.clone(),
                ],
                vec![zero_poly.clone(); w],
                vec![bad_poly_2, zero_poly.clone(), zero_poly.clone(), zero_poly],
            ]),
            ..Default::default()
        },
    );
    let base_params = build_mp12_trapdoor_secret_constructor_params(
        Mp12TrapdoorSecretConstructorParamsOverrides {
            distribution: Some(Mp12TrapdoorDistribution::UniformTernary),
            ..Default::default()
        },
    );

    let row_err = |expected_rows, actual_rows| Mp12TrapdoorError::MatrixRowCountMismatch {
        expected_rows,
        actual_rows,
    };
    let col_err = |row_index, expected_columns, actual_columns| {
        Mp12TrapdoorError::MatrixColumnCountMismatch {
            row_index,
            expected_columns,
            actual_columns,
        }
    };
    let deg_err = Mp12TrapdoorError::LatticeRing(LatticeRingError::DegreeMismatch {
        expected_degree: CyclotomicDegree::Subring128,
        actual_degree: CyclotomicDegree::Primary256,
    });
    let invalid_cases = [
        (bad_rows, row_err(two_nu, two_nu - 1)),
        (bad_cols, col_err(2, w, w - 1)),
        (bad_deg, deg_err),
        (
            over_dist,
            Mp12TrapdoorError::TrapdoorDistributionBoundExceedsMaximum {
                max_abs_bound: MAX_TRAPDOOR_COEFF_ABS_BOUND,
                actual_abs_bound: 20_000,
            },
        ),
        (
            two_bad_coeffs,
            Mp12TrapdoorError::TrapdoorCoefficientOutOfBounds {
                row_index: 1,
                col_index: 2,
                coeff_index: 5,
                max_abs_bound: 1,
            },
        ),
    ];

    // Act
    let invalid_outcomes: Vec<_> = invalid_cases
        .into_iter()
        .map(|(p, expected)| (Mp12TrapdoorSecret::try_new(p), expected))
        .collect();
    let valid = Mp12TrapdoorSecret::try_new(base_params).expect("valid ternary trapdoor");

    // Assert
    for (outcome, expected_err) in invalid_outcomes {
        assert_eq!(outcome, Err(expected_err));
    }
    assert!(valid.max_slot_s1_squared_q30() > 0);
} // trapdoor_secret_try_new_enforces_shapes_tail_ceiling_and_lowest_violation_index

/// Covers: CR-07@v2, CR-08@v2, E93, E94, BRANCH-PERTURBATION-SHAPE-RING-OR-WIDTH-INVALID, BRANCH-PERTURBATION-VALID
/// Contract: Mp12Perturbation::try_new validates gadget smoothing width, target rounding inequality, vector counts, degrees, and rings.
/// Arrange: sub-smoothing gadget width 64 (for b=64), sub-rounding target width 65 (<= sqrt(65^2 + 16)), wrong p1/p2/w_bar/w_gadget lengths, wrong degree/ring, and valid perturbation params.
/// Act: invoke Mp12Perturbation::try_new across all invalid and valid parameter sets.
/// Assert: every invalid case scrubs buffers and returns its exact Mp12TrapdoorError while valid params construct move-only Mp12Perturbation.
#[test]
fn perturbation_try_new_validates_widths_shapes_degrees_and_rings() {
    // Arrange
    let sub_g_width = build_gaussian_width(GaussianWidthConstructorParamsOverrides {
        numerator: Some(64),
        denominator: Some(1),
    });
    let low_t_width = build_gaussian_width(GaussianWidthConstructorParamsOverrides {
        numerator: Some(65),
        denominator: Some(1),
    });
    let default_ring = build_prime_ring_descriptor(PrimeRingDescriptorConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Subring128),
        modulus: Some(E77_SET2_P),
    });
    let ring_poly = build_ring_polynomial(RingPolynomialConstructorParamsOverrides {
        ring: Some(default_ring),
        coefficients: None,
    });
    let signed_poly = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Subring128),
        coefficients: None,
    });
    let wrong_deg_poly = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Primary256),
        coefficients: None,
    });
    let other_ring = build_prime_ring_descriptor(PrimeRingDescriptorConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Subring128),
        modulus: Some(C12_CAT3_STAT_P),
    });
    let wrong_ring_poly = build_ring_polynomial(RingPolynomialConstructorParamsOverrides {
        ring: Some(other_ring),
        coefficients: None,
    });
    let bad_g =
        build_mp12_perturbation_constructor_params(Mp12PerturbationConstructorParamsOverrides {
            gadget_width: Some(sub_g_width),
            ..Default::default()
        });
    let bad_t =
        build_mp12_perturbation_constructor_params(Mp12PerturbationConstructorParamsOverrides {
            target_width: Some(low_t_width),
            ..Default::default()
        });
    let bad_p1 =
        build_mp12_perturbation_constructor_params(Mp12PerturbationConstructorParamsOverrides {
            p1: Some(vec![signed_poly.clone(); 3]),
            ..Default::default()
        });
    let bad_p2 =
        build_mp12_perturbation_constructor_params(Mp12PerturbationConstructorParamsOverrides {
            p2: Some(vec![signed_poly.clone(); 3]),
            ..Default::default()
        });
    let bad_wbar =
        build_mp12_perturbation_constructor_params(Mp12PerturbationConstructorParamsOverrides {
            w_bar: Some(vec![ring_poly.clone(); 1]),
            ..Default::default()
        });
    let bad_wgad =
        build_mp12_perturbation_constructor_params(Mp12PerturbationConstructorParamsOverrides {
            w_gadget: Some(vec![ring_poly.clone(); 1]),
            ..Default::default()
        });
    let bad_deg =
        build_mp12_perturbation_constructor_params(Mp12PerturbationConstructorParamsOverrides {
            p1: Some(vec![
                wrong_deg_poly,
                signed_poly.clone(),
                signed_poly.clone(),
                signed_poly,
            ]),
            ..Default::default()
        });
    let bad_ring =
        build_mp12_perturbation_constructor_params(Mp12PerturbationConstructorParamsOverrides {
            w_bar: Some(vec![wrong_ring_poly, ring_poly]),
            ..Default::default()
        });
    let valid_params = build_mp12_perturbation_constructor_params(
        Mp12PerturbationConstructorParamsOverrides::default(),
    );

    let row_err = |expected_rows, actual_rows| Mp12TrapdoorError::MatrixRowCountMismatch {
        expected_rows,
        actual_rows,
    };
    let deg_err = Mp12TrapdoorError::LatticeRing(LatticeRingError::DegreeMismatch {
        expected_degree: CyclotomicDegree::Subring128,
        actual_degree: CyclotomicDegree::Primary256,
    });
    let invalid_cases = [
        (
            bad_g,
            Mp12TrapdoorError::GadgetWidthBelowSmoothingBound {
                gadget_base: 64,
                width_numerator: 64,
                width_denominator: 1,
            },
        ),
        (
            bad_t,
            Mp12TrapdoorError::TargetWidthBelowSmoothingBound {
                target_numerator: 65,
                target_denominator: 1,
                gadget_numerator: 65,
                gadget_denominator: 1,
                slot_index: None,
                pivot_row: None,
            },
        ),
        (bad_p1, row_err(4, 3)),
        (bad_p2, row_err(4, 3)),
        (bad_wbar, row_err(2, 1)),
        (bad_wgad, row_err(2, 1)),
        (bad_deg, deg_err),
        (
            bad_ring,
            Mp12TrapdoorError::LatticeRing(LatticeRingError::RingDescriptorMismatch {
                expected_degree: CyclotomicDegree::Subring128,
                expected_modulus: E77_SET2_P,
                actual_degree: CyclotomicDegree::Subring128,
                actual_modulus: C12_CAT3_STAT_P,
            }),
        ),
    ];

    // Act
    let invalid_outcomes: Vec<_> = invalid_cases
        .into_iter()
        .map(|(p, expected)| (Mp12Perturbation::try_new(p), expected))
        .collect();
    let valid = Mp12Perturbation::try_new(valid_params).expect("valid perturbation");

    // Assert
    for (outcome, expected_err) in invalid_outcomes {
        assert_eq!(outcome, Err(expected_err));
    }
    assert_eq!(valid.p1().len(), 4);
    assert_eq!(valid.p2().len(), 4);
} // perturbation_try_new_validates_widths_shapes_degrees_and_rings

/// Covers: CR-07@v2, E93, E94, BRANCH-SECRET-CONTAINERS-REDACTED-ZEROIZED-AND-CT-EQ@v2, BRANCH-ERRORS-AND-SINGLE-USE-RECOVERY
/// Contract: Mp12TrapdoorSecret, Mp12Perturbation, and recovery errors redact secrets in Debug/Display, scrub on Drop (recording post-scrub summaries only while ContainerScrubObservationGuard is alive and disarming plus emptying stores on guard drop), compare in constant time, and recover single-use inputs.
/// Arrange: sentinel secret coefficient 12_345 in T_0 and Mp12Perturbation, unarmed and unread-guard containers, local/collaborator Mp12TrapdoorError variants, Mp12SingleUseCoinError, and Mp12OnlineSampleError.
/// Act: drop unarmed containers, drop an armed guard without draining snapshots, format diagnostics, evaluate ct_eq/eq, arm and drain primary containers, drop peers after guard drop, inspect Error::source, and consume into_unconsumed_coin / into_unconsumed.
/// Assert: unarmed drops and unread-guard drop leave disarmed empty stores, diagnostics omit "12345", armed guard records zeroized summaries, ct_eq distinguishes altered secrets, Error::source delegates properly, and recovered coins commit cleanly.
#[test]
fn secret_containers_and_recovery_errors_redact_zeroize_compare_ct_and_recover_inputs() {
    // Arrange
    fn assert_send_sync_static<T: Send + Sync + 'static>() {}
    assert_send_sync_static::<Mp12TrapdoorError>();
    assert_send_sync_static::<Mp12SingleUseCoinError>();
    assert_send_sync_static::<Mp12OnlineSampleError>();

    let unarmed_trapdoor =
        build_mp12_trapdoor_secret(Mp12TrapdoorSecretConstructorParamsOverrides::default());
    let unarmed_pert =
        build_mp12_perturbation(Mp12PerturbationConstructorParamsOverrides::default());
    let unread_trapdoor = unarmed_trapdoor.clone();
    let unread_pert =
        build_mp12_perturbation(Mp12PerturbationConstructorParamsOverrides::default());

    let wide_r0_w = build_gaussian_width(GaussianWidthConstructorParamsOverrides {
        numerator: Some(700),
        denominator: Some(1),
    });
    let zero_poly = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Subring128),
        coefficients: Some(vec![0_i64; 128]),
    });
    let mut sentinel_coeffs = vec![0_i64; 128];
    sentinel_coeffs[0] = 12_345;
    let sentinel_poly = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Subring128),
        coefficients: Some(sentinel_coeffs.clone()),
    });
    let mut altered_coeffs = sentinel_coeffs;
    altered_coeffs[0] = 12_344;
    let altered_poly = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Subring128),
        coefficients: Some(altered_coeffs),
    });
    let trapdoor_a = build_mp12_trapdoor_secret(Mp12TrapdoorSecretConstructorParamsOverrides {
        distribution: Some(Mp12TrapdoorDistribution::ZeroCenteredGaussian { width: wide_r0_w }),
        r0_rows: Some(vec![
            vec![
                sentinel_poly.clone(),
                zero_poly.clone(),
                zero_poly.clone(),
                zero_poly.clone(),
            ],
            vec![zero_poly.clone(); 4],
            vec![zero_poly.clone(); 4],
            vec![zero_poly.clone(); 4],
        ]),
        ..Default::default()
    });
    let trapdoor_a_clone = trapdoor_a.clone();
    let trapdoor_b = build_mp12_trapdoor_secret(Mp12TrapdoorSecretConstructorParamsOverrides {
        distribution: Some(Mp12TrapdoorDistribution::ZeroCenteredGaussian { width: wide_r0_w }),
        r0_rows: Some(vec![
            vec![
                altered_poly,
                zero_poly.clone(),
                zero_poly.clone(),
                zero_poly.clone(),
            ],
            vec![zero_poly.clone(); 4],
            vec![zero_poly.clone(); 4],
            vec![zero_poly.clone(); 4],
        ]),
        ..Default::default()
    });
    let pert_a = build_mp12_perturbation(Mp12PerturbationConstructorParamsOverrides {
        p1: Some(vec![
            sentinel_poly,
            zero_poly.clone(),
            zero_poly.clone(),
            zero_poly,
        ]),
        ..Default::default()
    });
    let pert_b = build_mp12_perturbation(Mp12PerturbationConstructorParamsOverrides::default());

    let ring_err =
        Mp12TrapdoorError::LatticeRing(LatticeRingError::SignedCoefficientMinOverflow { index: 0 });
    let gauss_err = Mp12TrapdoorError::DiscreteGaussian(DiscreteGaussianError::EmptyDomainTag);
    let sec_err = Mp12TrapdoorError::SecretWrapper(SecretWrapperError::ZeroDeclaredByteLength);
    let su_err = Mp12TrapdoorError::SingleUseWrapper(SingleUseWrapperError::PayloadKindMismatch {
        expected_kind: SingleUsePayloadKind::Secret,
        actual_kind: SingleUsePayloadKind::Public,
    });
    let coin_err = build_mp12_single_use_coin_error(Mp12SingleUseCoinErrorOverrides::default());
    let coin_err_same =
        build_mp12_single_use_coin_error(Mp12SingleUseCoinErrorOverrides::default());
    let coin_err_diff = build_mp12_single_use_coin_error(Mp12SingleUseCoinErrorOverrides {
        reason: Some(Mp12TrapdoorError::SeedABarMismatch),
        unconsumed_coin: None,
    });
    let online_err = build_mp12_online_sample_error(Mp12OnlineSampleErrorOverrides::default());
    let online_err_same = build_mp12_online_sample_error(Mp12OnlineSampleErrorOverrides::default());
    let online_err_diff = build_mp12_online_sample_error(Mp12OnlineSampleErrorOverrides {
        reason: Some(Mp12TrapdoorError::SeedABarMismatch),
        unconsumed: None,
    });

    // Act
    drop(unarmed_trapdoor);
    drop(unarmed_pert);
    let unarmed_before_clean = !is_container_scrub_armed()
        && recorded_trapdoor_snapshot_count() == 0
        && recorded_perturbation_snapshot_count() == 0;

    {
        let _unread_guard = arm_container_scrub_observations();
        drop(unread_trapdoor);
        drop(unread_pert);
    }
    let unread_guard_drop_clean = !is_container_scrub_armed()
        && recorded_trapdoor_snapshot_count() == 0
        && recorded_perturbation_snapshot_count() == 0;

    let t_dbg = format!("{trapdoor_a:?}");
    let t_disp = format!("{trapdoor_a}");
    let p_dbg = format!("{pert_a:?}");
    let p_disp = format!("{pert_a}");
    let t_eq_same =
        bool::from(trapdoor_a.ct_eq(&trapdoor_a_clone)) && (trapdoor_a == trapdoor_a_clone);
    let t_eq_diff = bool::from(trapdoor_a.ct_eq(&trapdoor_b)) || (trapdoor_a == trapdoor_b);
    let p_eq_diff = bool::from(pert_a.ct_eq(&pert_b)) || (pert_a == pert_b);

    let (t_snaps, p_snaps) = {
        let guard = arm_container_scrub_observations();
        drop(trapdoor_a);
        drop(pert_a);
        (
            guard.take_trapdoor_snapshots(),
            guard.take_perturbation_snapshots(),
        )
    };

    drop(trapdoor_a_clone);
    drop(pert_b);
    let disarmed_after_clean = !is_container_scrub_armed()
        && recorded_trapdoor_snapshot_count() == 0
        && recorded_perturbation_snapshot_count() == 0;

    let expected_coin_secret_form = SecretFormDescriptor::EntropyDraw {
        declared_byte_length: MIN_SAMPLER_SEED_BYTE_LENGTH,
    };
    let [expected_coin_a, expected_coin_b] = [0_u8, 1_u8].map(|_| {
        build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(SingleUseFormDescriptor::Unscoped {
                secret_form: expected_coin_secret_form,
            }),
            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(expected_coin_secret_form),
                    secret_bytes: Some(DEFAULT_MP12_TRAPDOOR_TEST_SEED.to_vec()),
                },
            ))),
        })
    });
    let expected_pert =
        build_mp12_perturbation(Mp12PerturbationConstructorParamsOverrides::default());

    let coin_err_eq = (coin_err == coin_err_same) && (coin_err != coin_err_diff);
    let coin_dbg = format!("{coin_err:?}");
    let coin_disp = format!("{coin_err}");
    let coin_reason_eq = coin_err
        .source()
        .and_then(|src| src.downcast_ref::<Mp12TrapdoorError>())
        == Some(&Mp12TrapdoorError::EmptyDomainTag);
    let recovered_coin = coin_err.into_unconsumed_coin();
    let recovered_coin_matches = recovered_coin == expected_coin_a;
    let commit_params = build_single_use_commit_params(SingleUseCommitParamsOverrides {
        mode: Some(SingleUseCommitMode::OutputEmission),
    });
    let coin_commit = recovered_coin.commit(commit_params);

    let online_err_eq = (online_err == online_err_same) && (online_err != online_err_diff);
    let online_dbg = format!("{online_err:?}");
    let online_disp = format!("{online_err}");
    let online_reason_eq = online_err
        .source()
        .and_then(|src| src.downcast_ref::<Mp12TrapdoorError>())
        == Some(&Mp12TrapdoorError::EmptyDomainTag);
    let recovered_online = online_err.into_unconsumed();
    let recovered_online_matches = recovered_online.perturbation == expected_pert
        && recovered_online.online_coin == expected_coin_b;
    let online_commit = recovered_online.online_coin.commit(commit_params);

    // Assert
    fn assert_source<E: Error + PartialEq + std::fmt::Debug + 'static>(
        outer: &Mp12TrapdoorError,
        expected: &E,
    ) {
        assert_eq!(
            outer.source().and_then(|src| src.downcast_ref::<E>()),
            Some(expected)
        );
    }
    assert!(unarmed_before_clean && unread_guard_drop_clean);
    assert!(!t_dbg.contains("12345") && !t_disp.contains("12345"));
    assert!(!p_dbg.contains("12345") && !p_disp.contains("12345"));
    assert!(t_eq_same && !t_eq_diff && !p_eq_diff);
    assert_eq!(t_snaps, vec![0_u128]);
    assert_eq!(
        p_snaps,
        vec![PerturbationScrubSnapshot {
            p1_len: 0,
            p2_len: 0,
            w_bar_len: 0,
            w_gad_len: 0,
        }]
    );
    assert!(disarmed_after_clean);
    assert_source(
        &ring_err,
        &LatticeRingError::SignedCoefficientMinOverflow { index: 0 },
    );
    assert_source(&gauss_err, &DiscreteGaussianError::EmptyDomainTag);
    assert_source(&sec_err, &SecretWrapperError::ZeroDeclaredByteLength);
    assert_source(
        &su_err,
        &SingleUseWrapperError::PayloadKindMismatch {
            expected_kind: SingleUsePayloadKind::Secret,
            actual_kind: SingleUsePayloadKind::Public,
        },
    );
    assert!(Mp12TrapdoorError::SeedABarMismatch.source().is_none());
    assert!(
        coin_err_eq
            && !coin_dbg.is_empty()
            && !coin_disp.is_empty()
            && coin_reason_eq
            && recovered_coin_matches
    );
    assert!(coin_commit.is_ok());
    assert!(
        online_err_eq
            && !online_dbg.is_empty()
            && !online_disp.is_empty()
            && online_reason_eq
            && recovered_online_matches
    );
    assert_eq!(recovered_online.perturbation.p1().len(), 4);
    assert!(online_commit.is_ok());
} // secret_containers_and_recovery_errors_redact_zeroize_compare_ct_and_recover_inputs
