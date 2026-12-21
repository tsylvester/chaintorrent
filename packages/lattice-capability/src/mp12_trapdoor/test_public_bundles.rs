//! Unit tests proving `Mp12PublicParityMatrix`, `Mp12ErasedRzHintBundle`, and `Mp12PlantedBezoutHintBundle`
//! constructors, shape invariants, and ring/degree alignment.

#![allow(clippy::expect_used)]

use crate::ntt_ring::{
    C12_CAT3_STAT_P, CyclotomicDegree, E77_SET2_P, LatticeRingError,
    PrimeRingDescriptorConstructorParamsOverrides, RingPolynomialConstructorParamsOverrides,
    SignedPolynomialConstructorParamsOverrides, build_prime_ring_descriptor, build_ring_polynomial,
    build_signed_polynomial,
};

use super::interface::{
    HINT_COLUMN_COUNT, Mp12ErasedRzHintBundle, Mp12HintColumnKind, Mp12PlantedBezoutHintBundle,
    Mp12PublicParityMatrix, Mp12TrapdoorError,
};
use super::mock::{
    Mp12ErasedRzHintBundleConstructorParamsOverrides,
    Mp12PlantedBezoutHintBundleConstructorParamsOverrides,
    Mp12PublicParityMatrixConstructorParamsOverrides,
    build_mp12_erased_rz_hint_bundle_constructor_params,
    build_mp12_planted_bezout_hint_bundle_constructor_params,
    build_mp12_public_parity_matrix_constructor_params,
};

/// Covers: CR-08@v2, E93, E94, BRANCH-PARITY-MATRIX-SHAPE-OR-RING-MISMATCH, BRANCH-PARITY-MATRIX-VALID
/// Contract: Mp12PublicParityMatrix::try_new validates nu x nu A'_bar and nu x w A_{gad} shapes and ring descriptors.
/// Arrange: valid default parity matrix params alongside mutated row counts, column counts, and mismatched ring polynomial.
/// Act: invoke Mp12PublicParityMatrix::try_new across all invalid and valid inputs and inspect row accessors.
/// Assert: invalid shapes/rings return exact typed errors while valid params construct Mp12PublicParityMatrix with expected rows.
#[test]
fn public_parity_matrix_try_new_validates_shapes_and_ring_alignment() {
    // Arrange
    let default_ring = build_prime_ring_descriptor(PrimeRingDescriptorConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Subring128),
        modulus: Some(E77_SET2_P),
    });
    let ring_poly = build_ring_polynomial(RingPolynomialConstructorParamsOverrides {
        ring: Some(default_ring),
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
    let nu = 2_usize;
    let w = 4_usize;
    let bad_abar_rows = build_mp12_public_parity_matrix_constructor_params(
        Mp12PublicParityMatrixConstructorParamsOverrides {
            a_bar_prime_rows: Some(vec![vec![ring_poly.clone(); nu]]),
            ..Default::default()
        },
    );
    let bad_abar_cols = build_mp12_public_parity_matrix_constructor_params(
        Mp12PublicParityMatrixConstructorParamsOverrides {
            a_bar_prime_rows: Some(vec![
                vec![ring_poly.clone(); nu],
                vec![ring_poly.clone(); 1],
            ]),
            ..Default::default()
        },
    );
    let bad_agad_rows = build_mp12_public_parity_matrix_constructor_params(
        Mp12PublicParityMatrixConstructorParamsOverrides {
            a_gadget_rows: Some(vec![vec![ring_poly.clone(); w]]),
            ..Default::default()
        },
    );
    let bad_agad_cols = build_mp12_public_parity_matrix_constructor_params(
        Mp12PublicParityMatrixConstructorParamsOverrides {
            a_gadget_rows: Some(vec![vec![ring_poly.clone(); 3], vec![ring_poly.clone(); w]]),
            ..Default::default()
        },
    );
    let bad_ring = build_mp12_public_parity_matrix_constructor_params(
        Mp12PublicParityMatrixConstructorParamsOverrides {
            a_gadget_rows: Some(vec![
                vec![ring_poly.clone(); w],
                vec![
                    ring_poly.clone(),
                    ring_poly.clone(),
                    wrong_ring_poly,
                    ring_poly,
                ],
            ]),
            ..Default::default()
        },
    );
    let valid_params = build_mp12_public_parity_matrix_constructor_params(
        Mp12PublicParityMatrixConstructorParamsOverrides::default(),
    );

    // Act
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
    let invalid_outcomes: Vec<_> = [
        (bad_abar_rows, row_err(nu, nu - 1)),
        (bad_agad_rows, row_err(nu, nu - 1)),
        (bad_abar_cols, col_err(1, nu, nu - 1)),
        (bad_agad_cols, col_err(0, w, w - 1)),
        (
            bad_ring,
            Mp12TrapdoorError::LatticeRing(LatticeRingError::RingDescriptorMismatch {
                expected_degree: CyclotomicDegree::Subring128,
                expected_modulus: E77_SET2_P,
                actual_degree: CyclotomicDegree::Subring128,
                actual_modulus: C12_CAT3_STAT_P,
            }),
        ),
    ]
    .into_iter()
    .map(|(p, err)| (Mp12PublicParityMatrix::try_new(p), err))
    .collect();
    let valid = Mp12PublicParityMatrix::try_new(valid_params).expect("valid parity matrix");

    // Assert
    for (actual, expected_err) in invalid_outcomes {
        assert_eq!(actual, Err(expected_err));
    }
    assert_eq!(valid.a_bar_prime_row(0).map(<[_]>::len), Some(nu));
    assert_eq!(valid.a_gadget_row(1).map(<[_]>::len), Some(w));
    assert!(valid.a_bar_prime_row(nu).is_none());
    assert!(valid.a_gadget_row(nu).is_none());
} // public_parity_matrix_try_new_validates_shapes_and_ring_alignment

/// Covers: CR-07@v2, CR-08@v2, E93, E94, BRANCH-HINT-BUNDLE-SHAPE-OR-RING-MISMATCH, BRANCH-HINT-BUNDLE-VALID
/// Contract: Mp12ErasedRzHintBundle::try_new and Mp12PlantedBezoutHintBundle::try_new enforce 2 x nu A_1 columns over ring and mu_0 signed polynomials over degree.
/// Arrange: valid erased-R_Z and planted-Bezout hint bundle params plus mutated column counts, row counts, ring descriptors, vector lengths, and polynomial degrees.
/// Act: invoke try_new across all invalid and valid hint bundle configurations.
/// Assert: invalid configurations return exact MatrixColumnCountMismatch, MatrixRowCountMismatch, or LatticeRing errors, and valid bundles expose kind and accessors.
#[test]
fn hint_bundles_try_new_validate_a1_columns_and_signed_polynomial_degrees() {
    // Arrange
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
    let nu = 2_usize;
    let mu0 = 8_usize;

    let erased_bad_cols = build_mp12_erased_rz_hint_bundle_constructor_params(
        Mp12ErasedRzHintBundleConstructorParamsOverrides {
            a1_columns: Some(vec![vec![ring_poly.clone(); nu]]),
            ..Default::default()
        },
    );
    let erased_bad_rows = build_mp12_erased_rz_hint_bundle_constructor_params(
        Mp12ErasedRzHintBundleConstructorParamsOverrides {
            a1_columns: Some(vec![
                vec![ring_poly.clone(); nu],
                vec![ring_poly.clone(); 1],
            ]),
            ..Default::default()
        },
    );
    let erased_bad_ring = build_mp12_erased_rz_hint_bundle_constructor_params(
        Mp12ErasedRzHintBundleConstructorParamsOverrides {
            a1_columns: Some(vec![
                vec![wrong_ring_poly, ring_poly.clone()],
                vec![ring_poly; nu],
            ]),
            ..Default::default()
        },
    );
    let erased_bad_zlen = build_mp12_erased_rz_hint_bundle_constructor_params(
        Mp12ErasedRzHintBundleConstructorParamsOverrides {
            z_top: Some(vec![signed_poly.clone(); mu0 - 1]),
            ..Default::default()
        },
    );
    let erased_bad_m2deg = build_mp12_erased_rz_hint_bundle_constructor_params(
        Mp12ErasedRzHintBundleConstructorParamsOverrides {
            m2: Some(wrong_deg_poly.clone()),
            ..Default::default()
        },
    );
    let bezout_bad_dlen = build_mp12_planted_bezout_hint_bundle_constructor_params(
        Mp12PlantedBezoutHintBundleConstructorParamsOverrides {
            d_tilde: Some(vec![signed_poly; mu0 - 1]),
            ..Default::default()
        },
    );
    let bezout_bad_gdeg = build_mp12_planted_bezout_hint_bundle_constructor_params(
        Mp12PlantedBezoutHintBundleConstructorParamsOverrides {
            gram_polynomial: Some(wrong_deg_poly),
            ..Default::default()
        },
    );
    let erased_params = build_mp12_erased_rz_hint_bundle_constructor_params(
        Mp12ErasedRzHintBundleConstructorParamsOverrides::default(),
    );
    let bezout_params = build_mp12_planted_bezout_hint_bundle_constructor_params(
        Mp12PlantedBezoutHintBundleConstructorParamsOverrides::default(),
    );

    // Act
    let res_cols = Mp12ErasedRzHintBundle::try_new(erased_bad_cols);
    let res_rows = Mp12ErasedRzHintBundle::try_new(erased_bad_rows);
    let res_ring = Mp12ErasedRzHintBundle::try_new(erased_bad_ring);
    let res_zlen = Mp12ErasedRzHintBundle::try_new(erased_bad_zlen);
    let res_m2deg = Mp12ErasedRzHintBundle::try_new(erased_bad_m2deg);
    let res_dlen = Mp12PlantedBezoutHintBundle::try_new(bezout_bad_dlen);
    let res_gdeg = Mp12PlantedBezoutHintBundle::try_new(bezout_bad_gdeg);
    let ok_erased = Mp12ErasedRzHintBundle::try_new(erased_params).expect("valid erased bundle");
    let ok_bezout = Mp12PlantedBezoutHintBundle::try_new(bezout_params).expect("valid bezout");

    // Assert
    let col0_err =
        |expected_columns, actual_columns| Mp12TrapdoorError::MatrixColumnCountMismatch {
            row_index: 0,
            expected_columns,
            actual_columns,
        };
    let deg_err = Mp12TrapdoorError::LatticeRing(LatticeRingError::DegreeMismatch {
        expected_degree: CyclotomicDegree::Subring128,
        actual_degree: CyclotomicDegree::Primary256,
    });
    assert_eq!(res_cols, Err(col0_err(HINT_COLUMN_COUNT, 1)));
    assert_eq!(res_zlen, Err(col0_err(mu0, mu0 - 1)));
    assert_eq!(res_dlen, Err(col0_err(mu0, mu0 - 1)));
    assert_eq!(
        res_rows,
        Err(Mp12TrapdoorError::MatrixRowCountMismatch {
            expected_rows: nu,
            actual_rows: nu - 1,
        })
    );
    assert_eq!(
        res_ring,
        Err(Mp12TrapdoorError::LatticeRing(
            LatticeRingError::RingDescriptorMismatch {
                expected_degree: CyclotomicDegree::Subring128,
                expected_modulus: E77_SET2_P,
                actual_degree: CyclotomicDegree::Subring128,
                actual_modulus: C12_CAT3_STAT_P,
            }
        ))
    );
    assert_eq!(res_m2deg, Err(deg_err.clone()));
    assert_eq!(res_gdeg, Err(deg_err));
    assert_eq!(ok_erased.kind(), Mp12HintColumnKind::ErasedRzLinearHint);
    assert_eq!(ok_erased.a1_column(0).map(<[_]>::len), Some(nu));
    assert_eq!(ok_bezout.kind(), Mp12HintColumnKind::PlantedBezoutHint);
    assert_eq!(ok_bezout.a1_column(1).map(<[_]>::len), Some(nu));
} // hint_bundles_try_new_validate_a1_columns_and_signed_polynomial_degrees
