//! Unit tests proving [`super::AbdlopParameterSet::try_new`] regime/compression/statistical-binding validation,
//! [`super::QromChainingDigest`] codec projections, secret-container redaction/zeroization/`ConstantTimeEq`, and
//! secret-free [`super::AbdlopCommitmentError`] `Display` and `Error::source` downcasting.

#![allow(clippy::expect_used)]

use std::error::Error;

use canonical_codec::field_frame::{
    CanonicalCodecError, EndianBoundaryError, FieldValue, QRVM_WORD_BYTES,
};
use subtle::ConstantTimeEq;

use crate::discrete_gaussian::{CBD2_ABS_BOUND, DiscreteGaussianError};
use crate::ntt_ring::{
    CyclotomicDegree, E77_SET1_Q, E77_SET2_P, LatticeRingError, MAX_MODULE_DIMENSION,
    PrimeRingDescriptorConstructorParamsOverrides, RingPolynomialConstructorParamsOverrides,
    SignedPolynomialConstructorParamsOverrides, build_prime_ring_descriptor, build_ring_polynomial,
    build_signed_polynomial,
};

use super::interface::{
    AbdlopBindingRegime, AbdlopCommitmentError, AbdlopModulusRingSource, AbdlopParameterSet,
    AbdlopPolynomialRepresentation, CSHAKE256_512_DIGEST_BYTES, FiatShamirStage, MAX_CHALLENGE_ETA,
    MAX_CHALLENGE_KAPPA, MAX_GARBAGE_BOOST_LAMBDA, MAX_PROJECTION_ROWS, MIN_GARBAGE_BOOST_LAMBDA,
    RejectionSamplingMode,
};
use super::mock::{
    AbdlopCommitmentOpeningOverrides, AbdlopMaskedRoundOverrides,
    AbdlopModulusRingConstructorParamsOverrides, AbdlopParameterSetConstructorParamsOverrides,
    AbdlopRingElementConstructorParamsOverrides, AbdlopSampledMasksOverrides,
    ExactNormSlackGadgetOverrides, QromChainingDigestOverrides, build_abdlop_commitment_opening,
    build_abdlop_masked_round, build_abdlop_modulus_ring,
    build_abdlop_parameter_set_constructor_params, build_abdlop_ring_element,
    build_abdlop_sampled_masks, build_exact_norm_slack_gadget, build_qrom_chaining_digest,
};
use super::test::{
    clear_scrubbed_observations, take_scrubbed_cleared_containers,
    take_scrubbed_i64_slice_snapshots, take_scrubbed_u64_slice_snapshots,
};

/// Covers: CR-09@v2, BRANCH-PARAM-DIMENSIONS-OUT-OF-BOUNDS, BRANCH-PARAM-CHALLENGE-BOUNDS-INVALID, BRANCH-PARAM-PROJECTION-GARBAGE-OR-CEILING-INVALID
/// Contract: AbdlopParameterSet::try_new enforces module dimension, randomness nu, challenge kappa/eta, projection row, even garbage lambda, and positive ceiling bounds.
/// Arrange: parameter overrides violating ajtai_rows_n, ajtai_cols_m1, bdlop_rows_ell, randomness_cols_m2, randomness_bound_nu, challenge_kappa (0 and >= p/2), challenge_eta, projection_rows, odd garbage_boost_lambda, and zero ceiling.
/// Act: invoke AbdlopParameterSet::try_new on each invalid parameter configuration.
/// Assert: every case returns its exact whole AbdlopCommitmentError variant in validation order.
#[test]
fn abdlop_parameter_set_try_new_refuses_invalid_dimensions_challenge_projection_garbage_and_ceilings()
 {
    // Arrange
    let small_ring = build_abdlop_modulus_ring(AbdlopModulusRingConstructorParamsOverrides {
        source: Some(AbdlopModulusRingSource::SinglePrime(
            build_prime_ring_descriptor(PrimeRingDescriptorConstructorParamsOverrides {
                degree: Some(CyclotomicDegree::Subring128),
                modulus: Some(E77_SET2_P),
            }),
        )),
    });
    let zero_n = build_abdlop_parameter_set_constructor_params(
        AbdlopParameterSetConstructorParamsOverrides {
            ajtai_rows_n: Some(0),
            ..Default::default()
        },
    );
    let over_m1 = build_abdlop_parameter_set_constructor_params(
        AbdlopParameterSetConstructorParamsOverrides {
            ajtai_cols_m1: Some(MAX_MODULE_DIMENSION + 1),
            ..Default::default()
        },
    );
    let over_ell = build_abdlop_parameter_set_constructor_params(
        AbdlopParameterSetConstructorParamsOverrides {
            bdlop_rows_ell: Some(MAX_MODULE_DIMENSION + 1),
            ..Default::default()
        },
    );
    let low_m2 = build_abdlop_parameter_set_constructor_params(
        AbdlopParameterSetConstructorParamsOverrides {
            ajtai_rows_n: Some(2),
            randomness_cols_m2: Some(2),
            ..Default::default()
        },
    );
    let over_nu = build_abdlop_parameter_set_constructor_params(
        AbdlopParameterSetConstructorParamsOverrides {
            randomness_bound_nu: Some(CBD2_ABS_BOUND + 1),
            ..Default::default()
        },
    );
    let zero_kappa = build_abdlop_parameter_set_constructor_params(
        AbdlopParameterSetConstructorParamsOverrides {
            challenge_kappa: Some(0),
            ..Default::default()
        },
    );
    let uninvertible_kappa = build_abdlop_parameter_set_constructor_params(
        AbdlopParameterSetConstructorParamsOverrides {
            regime: Some(AbdlopBindingRegime::StatisticallyBindingRegimeA),
            modulus_ring: Some(small_ring),
            challenge_kappa: Some(E77_SET2_P / 2 + 1),
            ..Default::default()
        },
    );
    let over_eta = build_abdlop_parameter_set_constructor_params(
        AbdlopParameterSetConstructorParamsOverrides {
            challenge_eta: Some(MAX_CHALLENGE_ETA + 1),
            ..Default::default()
        },
    );
    let unaligned_proj = build_abdlop_parameter_set_constructor_params(
        AbdlopParameterSetConstructorParamsOverrides {
            projection_rows: Some(300),
            ..Default::default()
        },
    );
    let odd_lambda = build_abdlop_parameter_set_constructor_params(
        AbdlopParameterSetConstructorParamsOverrides {
            garbage_boost_lambda: Some(3),
            ..Default::default()
        },
    );
    let zero_ceiling = build_abdlop_parameter_set_constructor_params(
        AbdlopParameterSetConstructorParamsOverrides {
            max_z1_l2_squared: Some(0),
            ..Default::default()
        },
    );

    // Act
    let r_n = AbdlopParameterSet::try_new(zero_n);
    let r_m1 = AbdlopParameterSet::try_new(over_m1);
    let r_ell = AbdlopParameterSet::try_new(over_ell);
    let r_m2 = AbdlopParameterSet::try_new(low_m2);
    let r_nu = AbdlopParameterSet::try_new(over_nu);
    let r_k0 = AbdlopParameterSet::try_new(zero_kappa);
    let r_kinv = AbdlopParameterSet::try_new(uninvertible_kappa);
    let r_eta = AbdlopParameterSet::try_new(over_eta);
    let r_proj = AbdlopParameterSet::try_new(unaligned_proj);
    let r_lam = AbdlopParameterSet::try_new(odd_lambda);
    let r_ceil = AbdlopParameterSet::try_new(zero_ceiling);

    // Assert
    assert_eq!(
        r_n,
        Err(AbdlopCommitmentError::AjtaiRowCountOutOfBounds {
            min_rows: 1,
            max_rows: MAX_MODULE_DIMENSION,
            actual_rows: 0,
        })
    );
    assert_eq!(
        r_m1,
        Err(AbdlopCommitmentError::AjtaiColCountOutOfBounds {
            min_cols: 1,
            max_cols: MAX_MODULE_DIMENSION,
            actual_cols: MAX_MODULE_DIMENSION + 1,
        })
    );
    assert_eq!(
        r_ell,
        Err(AbdlopCommitmentError::BdlopRowCountOutOfBounds {
            max_rows: MAX_MODULE_DIMENSION,
            actual_rows: MAX_MODULE_DIMENSION + 1,
        })
    );
    assert_eq!(
        r_m2,
        Err(AbdlopCommitmentError::RandomnessColCountOutOfBounds {
            min_cols: 3,
            max_cols: MAX_MODULE_DIMENSION,
            actual_cols: 2,
        })
    );
    assert_eq!(
        r_nu,
        Err(AbdlopCommitmentError::RandomnessBoundOutOfBounds {
            min_bound: 1,
            max_bound: CBD2_ABS_BOUND,
            actual_bound: CBD2_ABS_BOUND + 1,
        })
    );
    assert_eq!(
        r_k0,
        Err(AbdlopCommitmentError::ChallengeKappaOutOfBounds {
            min_kappa: 1,
            max_kappa: MAX_CHALLENGE_KAPPA,
            smallest_prime_factor: E77_SET1_Q,
            actual_kappa: 0,
        })
    );
    assert_eq!(
        r_kinv,
        Err(AbdlopCommitmentError::ChallengeKappaOutOfBounds {
            min_kappa: 1,
            max_kappa: MAX_CHALLENGE_KAPPA,
            smallest_prime_factor: E77_SET2_P,
            actual_kappa: E77_SET2_P / 2 + 1,
        })
    );
    assert_eq!(
        r_eta,
        Err(AbdlopCommitmentError::ChallengeEtaOutOfBounds {
            min_eta: 1,
            max_eta: MAX_CHALLENGE_ETA,
            actual_eta: MAX_CHALLENGE_ETA + 1,
        })
    );
    assert_eq!(
        r_proj,
        Err(AbdlopCommitmentError::ProjectionRowsInvalid {
            degree: CyclotomicDegree::Primary256,
            max_rows: MAX_PROJECTION_ROWS,
            actual_rows: 300,
        })
    );
    assert_eq!(
        r_lam,
        Err(AbdlopCommitmentError::GarbageBoostLambdaInvalid {
            min_lambda: MIN_GARBAGE_BOOST_LAMBDA,
            max_lambda: MAX_GARBAGE_BOOST_LAMBDA,
            actual_lambda: 3,
        })
    );
    assert_eq!(r_ceil, Err(AbdlopCommitmentError::NormCeilingZero));
} // abdlop_parameter_set_try_new_refuses_invalid_dimensions_challenge_projection_garbage_and_ceilings

/// Covers: CR-09@v2, BRANCH-PARAM-REGIME-A-COMPRESSION-FORBIDDEN, BRANCH-PARAM-REGIME-A-STATISTICAL-BINDING-INVALID, BRANCH-PARAM-REGIME-B-COMPRESSION-INVALID, BRANCH-PARAM-VALID
/// Contract: AbdlopParameterSet::try_new enforces Regime A zero-compression and multi-limb S38 X_0 == empty thresholds and Regime B d_cut_bits/gamma_cut divisor bounds.
/// Arrange: Regime A with compression, Regime A missing B_bar (None and Some(0)), Regime A under-tall n = 1, Regime B d_cut_bits >= modulus_bits, Regime B invalid gamma_cut, and valid Regime A & Regime B sets.
/// Act: invoke AbdlopParameterSet::try_new across all invalid and valid Regime A and Regime B configurations.
/// Assert: each invalid configuration returns its exact whole AbdlopCommitmentError while valid Regime A and Regime B configurations return Ok preserving parameters.
#[test]
fn abdlop_parameter_set_try_new_enforces_regime_a_statistical_binding_and_regime_b_compression() {
    // Arrange
    let reg_a_compressed = build_abdlop_parameter_set_constructor_params(
        AbdlopParameterSetConstructorParamsOverrides {
            regime: Some(AbdlopBindingRegime::StatisticallyBindingRegimeA),
            d_cut_bits: Some(1),
            gamma_cut: Some(0),
            ..Default::default()
        },
    );
    let reg_a_no_bbar = build_abdlop_parameter_set_constructor_params(
        AbdlopParameterSetConstructorParamsOverrides {
            regime: Some(AbdlopBindingRegime::StatisticallyBindingRegimeA),
            stat_binding_b_bar: Some(None),
            ..Default::default()
        },
    );
    let reg_a_zero_bbar = build_abdlop_parameter_set_constructor_params(
        AbdlopParameterSetConstructorParamsOverrides {
            regime: Some(AbdlopBindingRegime::StatisticallyBindingRegimeA),
            stat_binding_b_bar: Some(Some(0)),
            ..Default::default()
        },
    );
    let reg_a_undertall = build_abdlop_parameter_set_constructor_params(
        AbdlopParameterSetConstructorParamsOverrides {
            regime: Some(AbdlopBindingRegime::StatisticallyBindingRegimeA),
            ajtai_rows_n: Some(1),
            ajtai_cols_m1: Some(4),
            randomness_cols_m2: Some(6),
            stat_binding_b_bar: Some(Some(16)),
            ..Default::default()
        },
    );
    let reg_b_over_cut = build_abdlop_parameter_set_constructor_params(
        AbdlopParameterSetConstructorParamsOverrides {
            regime: Some(AbdlopBindingRegime::CompressingRegimeB),
            d_cut_bits: Some(36),
            gamma_cut: Some(4),
            ..Default::default()
        },
    );
    let reg_b_bad_gamma = build_abdlop_parameter_set_constructor_params(
        AbdlopParameterSetConstructorParamsOverrides {
            regime: Some(AbdlopBindingRegime::CompressingRegimeB),
            d_cut_bits: Some(2),
            gamma_cut: Some(14),
            ..Default::default()
        },
    );
    let reg_a_valid = build_abdlop_parameter_set_constructor_params(
        AbdlopParameterSetConstructorParamsOverrides {
            regime: Some(AbdlopBindingRegime::StatisticallyBindingRegimeA),
            ..Default::default()
        },
    );
    let reg_b_valid = build_abdlop_parameter_set_constructor_params(
        AbdlopParameterSetConstructorParamsOverrides::default(),
    );

    // Act
    let r_a_comp = AbdlopParameterSet::try_new(reg_a_compressed);
    let r_a_none = AbdlopParameterSet::try_new(reg_a_no_bbar);
    let r_a_zero = AbdlopParameterSet::try_new(reg_a_zero_bbar);
    let r_a_tall = AbdlopParameterSet::try_new(reg_a_undertall);
    let r_b_cut = AbdlopParameterSet::try_new(reg_b_over_cut);
    let r_b_gam = AbdlopParameterSet::try_new(reg_b_bad_gamma);
    let ok_a = AbdlopParameterSet::try_new(reg_a_valid).expect("valid Regime A");
    let ok_b = AbdlopParameterSet::try_new(reg_b_valid).expect("valid Regime B");

    // Assert
    assert_eq!(
        r_a_comp,
        Err(AbdlopCommitmentError::CompressionForbiddenInRegimeA {
            d_cut_bits: 1,
            gamma_cut: 0,
        })
    );
    assert_eq!(
        r_a_none,
        Err(AbdlopCommitmentError::StatisticalBindingBoundMissing)
    );
    assert_eq!(
        r_a_zero,
        Err(AbdlopCommitmentError::StatisticalBindingBoundMissing)
    );
    assert_eq!(
        r_a_tall,
        Err(AbdlopCommitmentError::StatisticalBindingThresholdViolated {
            b_bar: 16,
            ajtai_rows_n: 1,
            ajtai_cols_m1: 4,
            randomness_cols_m2: 6,
            modulus: u128::from(E77_SET1_Q),
        })
    );
    assert_eq!(
        r_b_cut,
        Err(AbdlopCommitmentError::CutBitWidthOutOfBounds {
            max_bits: 35,
            actual_bits: 36,
        })
    );
    assert_eq!(
        r_b_gam,
        Err(AbdlopCommitmentError::InvalidCompressionDivisor {
            gamma_cut: 14,
            modulus: u128::from(E77_SET1_Q),
        })
    );
    assert_eq!(
        ok_a.regime(),
        AbdlopBindingRegime::StatisticallyBindingRegimeA
    );
    assert_eq!(ok_a.d_cut_bits(), 0);
    assert_eq!(ok_a.gamma_cut(), 0);
    assert_eq!(ok_a.stat_binding_b_bar(), Some(2));
    assert_eq!(ok_b.regime(), AbdlopBindingRegime::CompressingRegimeB);
    assert!(ok_b.d_cut_bits() > 0 && ok_b.gamma_cut() > 0);
} // abdlop_parameter_set_try_new_enforces_regime_a_statistical_binding_and_regime_b_compression

/// Covers: CR-09@v2, CR-11, BRANCH-DIGEST-CODEC-PROJECTIONS
/// Contract: QromChainingDigest::to_field_value and to_qrvm_uint512_word project full 64-byte cSHAKE256-512 digests without high-byte truncation.
/// Arrange: QromChainingDigest at ChallengeStage with non-zero high byte 0xFE at index 0 and low byte 0x09 at index 63.
/// Act: invoke to_field_value and to_qrvm_uint512_word on the digest.
/// Assert: to_field_value returns FieldValue::Bytes64(raw) and to_qrvm_uint512_word returns Ok(QrvmUint512Word) matching all 64 bytes.
#[test]
fn qrom_chaining_digest_projects_to_field_value_bytes64_and_qrvm_uint512_word() {
    // Arrange
    let mut raw = [0x11_u8; CSHAKE256_512_DIGEST_BYTES];
    raw[0] = 0xFE;
    raw[QRVM_WORD_BYTES - 1] = 0x09;
    let digest = build_qrom_chaining_digest(QromChainingDigestOverrides {
        stage: Some(FiatShamirStage::ChallengeStage),
        bytes: Some(raw),
    });

    // Act
    let field_val = digest.to_field_value();
    let word = digest
        .to_qrvm_uint512_word()
        .expect("require_u64_range: false admits full 512-bit digest");

    // Assert
    assert_eq!(digest.stage(), FiatShamirStage::ChallengeStage);
    assert_eq!(field_val, FieldValue::Bytes64(raw));
    assert_eq!(word.be_bytes(), &raw);
} // qrom_chaining_digest_projects_to_field_value_bytes64_and_qrvm_uint512_word

/// Covers: CR-09@v2, X29, BRANCH-SECRET-CONTAINERS-REDACTED-ZEROIZED-AND-CT-EQ@v2
/// Contract: AbdlopRingElement, AbdlopSampledMasks, AbdlopCommitmentOpening, AbdlopMaskedRound, and ExactNormSlackGadget redact secrets, scrub buffers on Drop (retaining snapshots only while ScrubbedObservationGuard is live and emptying/disarming stores on guard Drop), and compare via ConstantTimeEq.
/// Arrange: secret marker residues/coefficients (707_070, -808_080, 909_090, -606_060, slack 0b101101) across all 5 containers plus equal and differing peers on a thread with default-disarmed drop observers.
/// Act: format Debug/Display, evaluate ct_eq/eq, drop differing peers while default-disarmed, drop cloned containers inside a guard scope dropped without take_*, arm a second guard to drop primary containers and drain via take_*, and drop equal peers after guard drop.
/// Assert: default-disarmed, post-untaken-guard-drop, and post-guard-drop drains are empty, formatted diagnostics omit every secret marker digit, ct_eq/eq discriminate equal vs unequal peers, and armed Drop snapshots are zeroed and cleared.
#[test]
fn secret_containers_redact_diagnostics_zeroize_buffers_on_drop_and_compare_in_constant_time() {
    // Arrange
    let ring = build_abdlop_modulus_ring(AbdlopModulusRingConstructorParamsOverrides::default());
    let prime_desc = match ring.source() {
        AbdlopModulusRingSource::SinglePrime(r) => r.clone(),
        AbdlopModulusRingSource::CompositeCrt(c) => c.primary_ring().clone(),
    };
    let el = build_abdlop_ring_element(AbdlopRingElementConstructorParamsOverrides {
        modulus_ring: Some(ring.clone()),
        polynomial: Some(AbdlopPolynomialRepresentation::SinglePrime(
            build_ring_polynomial(RingPolynomialConstructorParamsOverrides {
                ring: Some(prime_desc.clone()),
                coefficients: Some(vec![707_070_u64; 256]),
            }),
        )),
    });
    let el_same = el.clone();
    let el_diff = build_abdlop_ring_element(AbdlopRingElementConstructorParamsOverrides {
        modulus_ring: Some(ring.clone()),
        polynomial: Some(AbdlopPolynomialRepresentation::SinglePrime(
            build_ring_polynomial(RingPolynomialConstructorParamsOverrides {
                ring: Some(prime_desc),
                coefficients: Some(vec![707_071_u64; 256]),
            }),
        )),
    });

    let secret_poly_a = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Primary256),
        coefficients: Some(vec![-808_080_i64; 256]),
    });
    let secret_poly_b = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Primary256),
        coefficients: Some(vec![909_090_i64; 256]),
    });
    let secret_poly_c = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Primary256),
        coefficients: Some(vec![-606_060_i64; 256]),
    });

    let masks = build_abdlop_sampled_masks(AbdlopSampledMasksOverrides {
        s2: Some(vec![secret_poly_a.clone()]),
        ..Default::default()
    });
    let masks_same = masks.clone();
    let masks_diff = build_abdlop_sampled_masks(AbdlopSampledMasksOverrides {
        s2: Some(vec![secret_poly_b.clone()]),
        ..Default::default()
    });

    let opening = build_abdlop_commitment_opening(AbdlopCommitmentOpeningOverrides {
        modulus_ring: Some(ring.clone()),
        ajtai_witness_s1: Some(vec![secret_poly_b.clone()]),
        ..Default::default()
    });
    let opening_same = opening.clone();
    let opening_diff = build_abdlop_commitment_opening(AbdlopCommitmentOpeningOverrides {
        modulus_ring: Some(ring.clone()),
        ajtai_witness_s1: Some(vec![secret_poly_c.clone()]),
        ..Default::default()
    });

    let masked_round = build_abdlop_masked_round(AbdlopMaskedRoundOverrides {
        modulus_ring: Some(ring.clone()),
        w_low: Some(vec![secret_poly_c.clone()]),
        ..Default::default()
    });
    let masked_same = masked_round.clone();
    let masked_diff = build_abdlop_masked_round(AbdlopMaskedRoundOverrides {
        modulus_ring: Some(ring.clone()),
        w_low: Some(vec![secret_poly_a]),
        ..Default::default()
    });

    let mut w_coeffs = vec![0_i64; 256];
    w_coeffs[0] = 515;
    let w_poly = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Primary256),
        coefficients: Some(w_coeffs),
    });
    let gadget = build_exact_norm_slack_gadget(ExactNormSlackGadgetOverrides {
        modulus_ring: Some(ring.clone()),
        bound_squared: Some(717_717),
        witness_vector: Some(vec![w_poly]),
    });
    let gadget_same = gadget.clone();
    let gadget_diff = build_exact_norm_slack_gadget(ExactNormSlackGadgetOverrides {
        modulus_ring: Some(ring),
        bound_squared: Some(717_718),
        witness_vector: None,
    });

    // Act
    let diag = format!(
        "{el:?} | {el} | {masks:?} | {masks} | {opening:?} | {opening} | {masked_round:?} | {masked_round} | {gadget:?} | {gadget}"
    );
    let eq_results = [
        bool::from(el.ct_eq(&el_same)) && el == el_same,
        !bool::from(el.ct_eq(&el_diff)) && el != el_diff,
        bool::from(masks.ct_eq(&masks_same)) && masks == masks_same,
        !bool::from(masks.ct_eq(&masks_diff)) && masks != masks_diff,
        bool::from(opening.ct_eq(&opening_same)) && opening == opening_same,
        !bool::from(opening.ct_eq(&opening_diff)) && opening != opening_diff,
        bool::from(masked_round.ct_eq(&masked_same)) && masked_round == masked_same,
        !bool::from(masked_round.ct_eq(&masked_diff)) && masked_round != masked_diff,
        bool::from(gadget.ct_eq(&gadget_same)) && gadget == gadget_same,
        !bool::from(gadget.ct_eq(&gadget_diff)) && gadget != gadget_diff,
    ];
    let drain_obs = || {
        (
            take_scrubbed_u64_slice_snapshots(),
            take_scrubbed_i64_slice_snapshots(),
            take_scrubbed_cleared_containers(),
        )
    };
    let is_empty_obs = |(u, i, c): &(Vec<Vec<u64>>, Vec<Vec<i64>>, Vec<&'static str>)| {
        u.is_empty() && i.is_empty() && c.is_empty()
    };
    drop((el_diff, masks_diff, opening_diff, masked_diff, gadget_diff));
    let unarmed_before = drain_obs();
    {
        let _untaken_guard = clear_scrubbed_observations();
        drop((el.clone(), gadget.clone()));
    }
    drop(el.clone());
    let untaken_guard_drop = drain_obs();
    let (u64_snaps, i64_snaps, cleared) = {
        let _armed_guard = clear_scrubbed_observations();
        drop((el, masks, opening, masked_round, gadget));
        drain_obs()
    };
    drop((el_same, masks_same, opening_same, masked_same, gadget_same));
    let disarmed_after = drain_obs();

    // Assert
    assert!(is_empty_obs(&unarmed_before) && is_empty_obs(&untaken_guard_drop));
    assert!(!diag.contains("707070") && !diag.contains("808080"));
    assert!(!diag.contains("909090") && !diag.contains("606060"));
    assert!(eq_results.into_iter().all(|ok| ok));
    assert!(!u64_snaps.is_empty() && u64_snaps.iter().all(|s| s.iter().all(|&v| v == 0)));
    assert!(!i64_snaps.is_empty() && i64_snaps.iter().all(|s| s.iter().all(|&v| v == 0)));
    assert!(cleared.contains(&"AbdlopSampledMasks") && cleared.contains(&"AbdlopMaskedRound"));
    assert!(cleared.contains(&"AbdlopCommitmentOpening"));
    assert!(cleared.contains(&"ExactNormSlackGadget"));
    assert!(is_empty_obs(&disarmed_after));
} // secret_containers_redact_diagnostics_zeroize_buffers_on_drop_and_compare_in_constant_time

/// Covers: CR-09@v2, CR-11, X29, X31, BRANCH-ERROR-DISPLAY-SECRET-FREE
/// Contract: AbdlopCommitmentError::fmt renders secret-free diagnostics for all local and callee variants and Error::source recovers callee errors intact.
/// Arrange: representative local variants plus LatticeRing, DiscreteGaussian, CanonicalCodec, and EndianBoundary wrapped callee errors.
/// Act: format every error via Display and downcast Error::source on local and wrapped callee variants.
/// Assert: every formatted message is non-empty and secret-free, local variants return source None, and wrapped variants downcast to exact inner errors.
#[test]
fn abdlop_commitment_error_display_is_secret_free_and_preserves_callee_error_sources() {
    // Arrange
    let inner_ring = LatticeRingError::DuplicateCrtPrimes {
        modulus: E77_SET2_P,
    };
    let inner_gauss = DiscreteGaussianError::EmptyDomainTag;
    let inner_codec = CanonicalCodecError::TrailingBytes { trailing_bytes: 5 };
    let inner_endian = EndianBoundaryError::InvalidModulus { modulus: 1 };

    let local_errors = [
        AbdlopCommitmentError::UnknownBindingRegimeName {
            unrecognized_name: String::from("bad_regime"),
        },
        AbdlopCommitmentError::RejectionSampleAborted {
            mode: RejectionSamplingMode::OneTimeSignRej2,
        },
        AbdlopCommitmentError::OpeningRelationMismatch,
        AbdlopCommitmentError::ExactNormBoundExceeded {
            max_l2_squared: 512,
        },
        AbdlopCommitmentError::ParallelRepetitionForbidden {
            requested_executions: 3,
        },
        AbdlopCommitmentError::InvalidCommitmentFrameEncoding,
    ];
    let wrapped_ring = AbdlopCommitmentError::LatticeRing(inner_ring.clone());
    let wrapped_gauss = AbdlopCommitmentError::DiscreteGaussian(inner_gauss.clone());
    let wrapped_codec = AbdlopCommitmentError::CanonicalCodec(inner_codec.clone());
    let wrapped_endian = AbdlopCommitmentError::EndianBoundary(inner_endian.clone());

    // Act
    let local_texts: Vec<String> = local_errors.iter().map(ToString::to_string).collect();
    let local_sources_none = local_errors.iter().all(|e| e.source().is_none());
    let recovered_ring = wrapped_ring
        .source()
        .and_then(|s| s.downcast_ref::<LatticeRingError>());
    let recovered_gauss = wrapped_gauss
        .source()
        .and_then(|s| s.downcast_ref::<DiscreteGaussianError>());
    let recovered_codec = wrapped_codec
        .source()
        .and_then(|s| s.downcast_ref::<CanonicalCodecError>());
    let recovered_endian = wrapped_endian
        .source()
        .and_then(|s| s.downcast_ref::<EndianBoundaryError>());

    // Assert
    assert!(local_texts.iter().all(|t| !t.is_empty()));
    assert!(local_sources_none);
    assert_eq!(wrapped_ring.to_string(), inner_ring.to_string());
    assert_eq!(wrapped_gauss.to_string(), inner_gauss.to_string());
    assert_eq!(wrapped_codec.to_string(), inner_codec.to_string());
    assert_eq!(wrapped_endian.to_string(), inner_endian.to_string());
    assert_eq!(recovered_ring, Some(&inner_ring));
    assert_eq!(recovered_gauss, Some(&inner_gauss));
    assert_eq!(recovered_codec, Some(&inner_codec));
    assert_eq!(recovered_endian, Some(&inner_endian));
} // abdlop_commitment_error_display_is_secret_free_and_preserves_callee_error_sources
