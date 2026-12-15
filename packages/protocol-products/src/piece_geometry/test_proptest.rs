//! Conformance and persisted regression-replay `proptest` tests for `GroupIndexProduct` and `PieceGeometryProduct`
//! multi-sample form builders and shrinking malformed-encoding generators.

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use proptest::test_runner::{
    Config, FileFailurePersistence, RngAlgorithm, TestCaseError, TestRng, TestRunner,
};

use super::{
    DecodeGroupIndexReceiptParamsOverrides, DecodeGroupIndexReceiptReturn,
    DecodePieceGeometryReceiptParamsOverrides, DecodePieceGeometryReceiptReturn,
    EncodeGroupIndexParamsOverrides, EncodePieceGeometryParamsOverrides, GroupIndexForm,
    GroupIndexProduct, MalformedGroupIndexStrategyParamsOverrides,
    MalformedPieceGeometryStrategyParamsOverrides, PieceGeometryForm, PieceGeometryProduct,
    arb_any_group_index_product, arb_any_piece_geometry_product, arb_group_index_product,
    arb_malformed_group_index_product, arb_malformed_piece_geometry_product,
    arb_piece_geometry_product, build_decode_group_index_receipt_params,
    build_decode_piece_geometry_receipt_params, build_encode_group_index_params,
    build_encode_piece_geometry_params, build_malformed_group_index_strategy_params,
    build_malformed_piece_geometry_strategy_params, malformed_group_index_regression_fixtures,
    malformed_piece_geometry_regression_fixtures,
};

const PIECE_GEOMETRY_PROPTEST_SEED: [u8; 32] = [0x47_u8; 32];

/// Covers: CR-01@v2, XA-01@v2, BRANCH-PROPTEST-GROUP-INDEX-FORM-BUILDER@v2, BRANCH-DECODE-GROUP-INDEX-VALID@v2
/// Contract: arb_group_index_product and arb_any_group_index_product emit valid GroupIndexProduct wrappers across every closed GroupIndexForm that pass decode_receipt and re-encode identically.
/// Arrange: seeded proptest TestRunners (64 cases per closed form and 64 cases across GroupIndexForm::ALL).
/// Act: run decode_receipt and GroupIndexProduct::encode round-trip checks over every generated GroupIndexProduct.
/// Assert: every form-specific and any-form proptest run returns Ok(()).
#[test]
fn arb_group_index_product_and_arb_any_group_index_product_pass_receipt_conformance() {
    // Arrange
    let forms = GroupIndexForm::ALL;

    // Act
    let mut form_outcomes = Vec::with_capacity(forms.len());
    for form in forms {
        let mut runner = TestRunner::new_with_rng(
            Config {
                cases: 64,
                failure_persistence: Some(Box::new(FileFailurePersistence::WithSource(
                    "proptest-regressions",
                ))),
                source_file: Some(file!()),
                ..Config::default()
            },
            TestRng::from_seed(RngAlgorithm::ChaCha, &PIECE_GEOMETRY_PROPTEST_SEED),
        );
        let strategy = arb_group_index_product(form);
        let outcome = runner.run(&strategy, |product| {
            if product.form() != form {
                return Err(TestCaseError::fail("emitted GroupIndexForm disagreed"));
            }
            let view = product
                .decode_receipt(build_decode_group_index_receipt_params(
                    DecodeGroupIndexReceiptParamsOverrides {
                        accepted_form: Some(form),
                    },
                ))
                .map_err(|err| TestCaseError::fail(err.to_string()))?;
            let reencoded = GroupIndexProduct::encode(build_encode_group_index_params(
                EncodeGroupIndexParamsOverrides {
                    form: Some(form),
                    view: Some(view),
                },
            ))
            .map_err(|err| TestCaseError::fail(err.to_string()))?;
            if reencoded != product {
                return Err(TestCaseError::fail(
                    "re-encoded GroupIndexProduct differed from generated product",
                ));
            }
            Ok(())
        });
        form_outcomes.push((form, outcome));
    }

    let mut any_runner = TestRunner::new_with_rng(
        Config {
            cases: 64,
            failure_persistence: Some(Box::new(FileFailurePersistence::WithSource(
                "proptest-regressions",
            ))),
            source_file: Some(file!()),
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &PIECE_GEOMETRY_PROPTEST_SEED),
    );
    let any_strategy = arb_any_group_index_product();
    let any_outcome = any_runner.run(&any_strategy, |product| {
        let form = product.form();
        let view = product
            .decode_receipt(build_decode_group_index_receipt_params(
                DecodeGroupIndexReceiptParamsOverrides {
                    accepted_form: Some(form),
                },
            ))
            .map_err(|err| TestCaseError::fail(err.to_string()))?;
        let reencoded = GroupIndexProduct::encode(build_encode_group_index_params(
            EncodeGroupIndexParamsOverrides {
                form: Some(form),
                view: Some(view),
            },
        ))
        .map_err(|err| TestCaseError::fail(err.to_string()))?;
        if reencoded != product {
            return Err(TestCaseError::fail(
                "re-encoded any-form GroupIndexProduct differed",
            ));
        }
        Ok(())
    });

    // Assert
    for (form, outcome) in form_outcomes {
        assert_eq!(outcome, Ok(()), "form {}", form.name());
    }
    assert_eq!(any_outcome, Ok(()));
} // arb_group_index_product_and_arb_any_group_index_product_pass_receipt_conformance

/// Covers: CR-01@v2, CR-06@v2, XA-01@v2, BRANCH-PROPTEST-MALFORMED-GROUP-INDEX-GENERATOR@v2
/// Contract: malformed_group_index_regression_fixtures are replayed ahead of seeded arb_malformed_group_index_product samples, and every emitted product carries form and fails decode_receipt.
/// Arrange: every closed form in GroupIndexForm::ALL, its persisted minimal regression fixtures, and a seeded FileFailurePersistence TestRunner (96 cases per form).
/// Act: replay every persisted regression fixture through decode_receipt first, then run arb_malformed_group_index_product for each form.
/// Assert: every fixture list is non-empty, every replayed fixture carries form and returns Err, and every proptest run returns Ok(()).
#[test]
fn malformed_group_index_fixtures_and_generator_fail_receipt_conformance_with_regression_replay() {
    // Arrange
    let forms = GroupIndexForm::ALL;

    // Act
    let mut form_outcomes = Vec::with_capacity(forms.len());
    for form in forms {
        let fixtures = malformed_group_index_regression_fixtures(form);
        let replay_outcomes: Vec<DecodeGroupIndexReceiptReturn> = fixtures
            .iter()
            .map(|fixture| {
                fixture.decode_receipt(build_decode_group_index_receipt_params(
                    DecodeGroupIndexReceiptParamsOverrides {
                        accepted_form: Some(form),
                    },
                ))
            })
            .collect();

        let mut runner = TestRunner::new_with_rng(
            Config {
                cases: 96,
                failure_persistence: Some(Box::new(FileFailurePersistence::WithSource(
                    "proptest-regressions",
                ))),
                source_file: Some(file!()),
                ..Config::default()
            },
            TestRng::from_seed(RngAlgorithm::ChaCha, &PIECE_GEOMETRY_PROPTEST_SEED),
        );
        let strategy =
            arb_malformed_group_index_product(build_malformed_group_index_strategy_params(
                MalformedGroupIndexStrategyParamsOverrides { form: Some(form) },
            ));
        let run_outcome = runner.run(&strategy, |malformed| {
            if malformed.form() != form {
                return Err(TestCaseError::fail(
                    "malformed GroupIndexProduct carried wrong form",
                ));
            }
            let decoded = malformed.decode_receipt(build_decode_group_index_receipt_params(
                DecodeGroupIndexReceiptParamsOverrides {
                    accepted_form: Some(form),
                },
            ));
            if decoded.is_ok() {
                return Err(TestCaseError::fail(
                    "malformed GroupIndexProduct unexpectedly decoded Ok",
                ));
            }
            Ok(())
        });
        form_outcomes.push((form, fixtures, replay_outcomes, run_outcome));
    }

    // Assert
    for (form, fixtures, replay_outcomes, run_outcome) in form_outcomes {
        assert!(
            !fixtures.is_empty(),
            "persisted fixtures must be non-empty for {}",
            form.name()
        );
        for (idx, (fixture, replay)) in fixtures.iter().zip(replay_outcomes).enumerate() {
            assert_eq!(fixture.form(), form, "form {} fixture {idx}", form.name());
            assert!(
                replay.is_err(),
                "form {} persisted fixture {idx} unexpectedly decoded Ok",
                form.name()
            );
        }
        assert_eq!(run_outcome, Ok(()), "form {}", form.name());
    }
} // malformed_group_index_fixtures_and_generator_fail_receipt_conformance_with_regression_replay

/// Covers: CR-01@v2, CR-06@v2, XA-01@v2, BRANCH-PROPTEST-PIECE-GEOMETRY-FORM-BUILDER@v2, BRANCH-DECODE-GEOMETRY-VALID@v2
/// Contract: arb_piece_geometry_product and arb_any_piece_geometry_product emit valid PieceGeometryProduct wrappers across all 8 closed forms that pass decode_receipt and re-encode identically.
/// Arrange: seeded FileFailurePersistence TestRunners (48 cases per closed form across PieceGeometryForm::ALL and 96 cases for arb_any_piece_geometry_product).
/// Act: run decode_receipt and PieceGeometryProduct::encode round-trip checks over every generated PieceGeometryProduct.
/// Assert: every per-form and any-form proptest run returns Ok(()).
#[test]
fn arb_piece_geometry_product_and_arb_any_piece_geometry_product_pass_receipt_conformance() {
    // Arrange
    let forms = PieceGeometryForm::ALL;

    // Act
    let mut form_outcomes = Vec::with_capacity(forms.len());
    for form in forms {
        let mut runner = TestRunner::new_with_rng(
            Config {
                cases: 48,
                failure_persistence: Some(Box::new(FileFailurePersistence::WithSource(
                    "proptest-regressions",
                ))),
                source_file: Some(file!()),
                ..Config::default()
            },
            TestRng::from_seed(RngAlgorithm::ChaCha, &PIECE_GEOMETRY_PROPTEST_SEED),
        );
        let strategy = arb_piece_geometry_product(form);
        let outcome = runner.run(&strategy, |product| {
            if product.form() != form {
                return Err(TestCaseError::fail("emitted PieceGeometryForm disagreed"));
            }
            let view = product
                .decode_receipt(build_decode_piece_geometry_receipt_params(
                    DecodePieceGeometryReceiptParamsOverrides {
                        accepted_form: Some(form),
                    },
                ))
                .map_err(|err| TestCaseError::fail(err.to_string()))?;
            let reencoded = PieceGeometryProduct::encode(build_encode_piece_geometry_params(
                EncodePieceGeometryParamsOverrides {
                    form: Some(form),
                    view: Some(view),
                },
            ))
            .map_err(|err| TestCaseError::fail(err.to_string()))?;
            if reencoded != product {
                return Err(TestCaseError::fail(
                    "re-encoded PieceGeometryProduct differed from generated product",
                ));
            }
            Ok(())
        });
        form_outcomes.push((form, outcome));
    }

    let mut any_runner = TestRunner::new_with_rng(
        Config {
            cases: 96,
            failure_persistence: Some(Box::new(FileFailurePersistence::WithSource(
                "proptest-regressions",
            ))),
            source_file: Some(file!()),
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &PIECE_GEOMETRY_PROPTEST_SEED),
    );
    let any_strategy = arb_any_piece_geometry_product();
    let any_outcome = any_runner.run(&any_strategy, |product| {
        let form = product.form();
        let view = product
            .decode_receipt(build_decode_piece_geometry_receipt_params(
                DecodePieceGeometryReceiptParamsOverrides {
                    accepted_form: Some(form),
                },
            ))
            .map_err(|err| TestCaseError::fail(err.to_string()))?;
        let reencoded = PieceGeometryProduct::encode(build_encode_piece_geometry_params(
            EncodePieceGeometryParamsOverrides {
                form: Some(form),
                view: Some(view),
            },
        ))
        .map_err(|err| TestCaseError::fail(err.to_string()))?;
        if reencoded != product {
            return Err(TestCaseError::fail(
                "re-encoded any-form PieceGeometryProduct differed",
            ));
        }
        Ok(())
    });

    // Assert
    for (form, outcome) in form_outcomes {
        assert_eq!(outcome, Ok(()), "form {}", form.name());
    }
    assert_eq!(any_outcome, Ok(()));
} // arb_piece_geometry_product_and_arb_any_piece_geometry_product_pass_receipt_conformance

/// Covers: CR-01@v2, CR-06@v2, XA-01@v2, BRANCH-PROPTEST-MALFORMED-PIECE-GEOMETRY-GENERATOR@v2
/// Contract: malformed_piece_geometry_regression_fixtures are replayed ahead of seeded arb_malformed_piece_geometry_product samples, and every emitted product carries form and fails decode_receipt.
/// Arrange: all 8 closed forms in PieceGeometryForm::ALL, each form's persisted minimal regression fixtures, and a seeded FileFailurePersistence TestRunner (96 cases per form).
/// Act: replay every persisted regression fixture through decode_receipt first, then run arb_malformed_piece_geometry_product for each form.
/// Assert: every fixture list is non-empty, every replayed fixture carries form and returns Err, and every proptest run returns Ok(()).
#[test]
fn malformed_piece_geometry_fixtures_and_generator_fail_receipt_conformance_with_regression_replay()
{
    // Arrange
    let forms = PieceGeometryForm::ALL;

    // Act
    let mut form_outcomes = Vec::with_capacity(forms.len());
    for form in forms {
        let fixtures = malformed_piece_geometry_regression_fixtures(form);
        let replay_outcomes: Vec<DecodePieceGeometryReceiptReturn> = fixtures
            .iter()
            .map(|fixture| {
                fixture.decode_receipt(build_decode_piece_geometry_receipt_params(
                    DecodePieceGeometryReceiptParamsOverrides {
                        accepted_form: Some(form),
                    },
                ))
            })
            .collect();

        let mut runner = TestRunner::new_with_rng(
            Config {
                cases: 96,
                failure_persistence: Some(Box::new(FileFailurePersistence::WithSource(
                    "proptest-regressions",
                ))),
                source_file: Some(file!()),
                ..Config::default()
            },
            TestRng::from_seed(RngAlgorithm::ChaCha, &PIECE_GEOMETRY_PROPTEST_SEED),
        );
        let strategy =
            arb_malformed_piece_geometry_product(build_malformed_piece_geometry_strategy_params(
                MalformedPieceGeometryStrategyParamsOverrides { form: Some(form) },
            ));
        let run_outcome = runner.run(&strategy, |malformed| {
            if malformed.form() != form {
                return Err(TestCaseError::fail(
                    "malformed PieceGeometryProduct carried wrong form",
                ));
            }
            let decoded = malformed.decode_receipt(build_decode_piece_geometry_receipt_params(
                DecodePieceGeometryReceiptParamsOverrides {
                    accepted_form: Some(form),
                },
            ));
            if decoded.is_ok() {
                return Err(TestCaseError::fail(
                    "malformed PieceGeometryProduct unexpectedly decoded Ok",
                ));
            }
            Ok(())
        });
        form_outcomes.push((form, fixtures, replay_outcomes, run_outcome));
    }

    // Assert
    for (form, fixtures, replay_outcomes, run_outcome) in form_outcomes {
        assert!(
            !fixtures.is_empty(),
            "persisted fixtures must be non-empty for {}",
            form.name()
        );
        for (idx, (fixture, replay)) in fixtures.iter().zip(replay_outcomes).enumerate() {
            assert_eq!(fixture.form(), form, "form {} fixture {idx}", form.name());
            assert!(
                replay.is_err(),
                "form {} persisted fixture {idx} unexpectedly decoded Ok",
                form.name()
            );
        }
        assert_eq!(run_outcome, Ok(()), "form {}", form.name());
    }
} // malformed_piece_geometry_fixtures_and_generator_fail_receipt_conformance_with_regression_replay
