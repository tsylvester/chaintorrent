//! Unit tests for `ScalarHashConformanceCheck::name`, `arb_scalar_hash_domain_tag`, and `arb_scalar_field_element`.

#![allow(clippy::expect_used, clippy::panic)]

use std::cell::Cell;
use std::collections::BTreeSet;

use proptest::test_runner::{Config, RngAlgorithm, TestCaseError, TestRng, TestRunner};

use super::{
    BLS12_381_SCALAR_MODULUS_BE, BN254_SCALAR_MODULUS_BE, MAX_SCALAR_HASH_DOMAIN_TAG_BYTES,
    SCALAR_FIELD_BYTE_LENGTH, ScalarFieldModulusId, ScalarHashConformanceCheck,
    ScalarHashDomainTag, ScalarHashDomainTagConstructorParamsOverrides, arb_scalar_field_element,
    arb_scalar_hash_domain_tag, build_scalar_hash_domain_tag_constructor_params,
};

const TEST_STRATEGY_SEED: [u8; 32] = [0x6B_u8; 32];

/// Covers: CR-08, CR-10, BRANCH-CONFORMANCE-CHECK-NAME
/// Contract: every closed ScalarHashConformanceCheck variant in ScalarHashConformanceCheck::ALL maps to its unique canonical lowercase ASCII spelling.
/// Arrange: table of all ten closed ScalarHashConformanceCheck variants paired with their expected canonical spellings.
/// Act: evaluate ScalarHashConformanceCheck::name across ScalarHashConformanceCheck::ALL and each table row.
/// Assert: ScalarHashConformanceCheck::ALL.len() equals 10, all ten spellings in ScalarHashConformanceCheck::ALL are distinct, and every row's name() equals its exact independent literal.
#[test]
fn scalar_hash_conformance_check_name_maps_all_ten_variants_to_distinct_spellings() {
    // Arrange
    struct Case {
        case_name: &'static str,
        branch_tag: &'static str,
        check: ScalarHashConformanceCheck,
        expected_name: &'static str,
    }
    let cases = [
        Case {
            case_name: "check_algorithm_id_match",
            branch_tag: "BRANCH-CONFORMANCE-CHECK-NAME",
            check: ScalarHashConformanceCheck::AlgorithmIdMatch,
            expected_name: "algorithm_id_match",
        },
        Case {
            case_name: "check_canonical_modulus_bounds",
            branch_tag: "BRANCH-CONFORMANCE-CHECK-NAME",
            check: ScalarHashConformanceCheck::CanonicalModulusBounds,
            expected_name: "canonical_modulus_bounds",
        },
        Case {
            case_name: "check_deterministic_repeatability",
            branch_tag: "BRANCH-CONFORMANCE-CHECK-NAME",
            check: ScalarHashConformanceCheck::DeterministicRepeatability,
            expected_name: "deterministic_repeatability",
        },
        Case {
            case_name: "check_domain_tag_separation",
            branch_tag: "BRANCH-CONFORMANCE-CHECK-NAME",
            check: ScalarHashConformanceCheck::DomainTagSeparation,
            expected_name: "domain_tag_separation",
        },
        Case {
            case_name: "check_payload_sensitivity",
            branch_tag: "BRANCH-CONFORMANCE-CHECK-NAME",
            check: ScalarHashConformanceCheck::PayloadSensitivity,
            expected_name: "payload_sensitivity",
        },
        Case {
            case_name: "check_raw_bytes_vs_structured_frame_separation",
            branch_tag: "BRANCH-CONFORMANCE-CHECK-NAME",
            check: ScalarHashConformanceCheck::RawBytesVsStructuredFrameSeparation,
            expected_name: "raw_bytes_vs_structured_frame_separation",
        },
        Case {
            case_name: "check_modulus_parameter_sensitivity",
            branch_tag: "BRANCH-CONFORMANCE-CHECK-NAME",
            check: ScalarHashConformanceCheck::ModulusParameterSensitivity,
            expected_name: "modulus_parameter_sensitivity",
        },
        Case {
            case_name: "check_oversized_payload_refusal",
            branch_tag: "BRANCH-CONFORMANCE-CHECK-NAME",
            check: ScalarHashConformanceCheck::OversizedPayloadRefusal,
            expected_name: "oversized_payload_refusal",
        },
        Case {
            case_name: "check_frame_schema_mismatch_refusal",
            branch_tag: "BRANCH-CONFORMANCE-CHECK-NAME",
            check: ScalarHashConformanceCheck::FrameSchemaMismatchRefusal,
            expected_name: "frame_schema_mismatch_refusal",
        },
        Case {
            case_name: "check_known_answer_vector_parity",
            branch_tag: "BRANCH-CONFORMANCE-CHECK-NAME",
            check: ScalarHashConformanceCheck::KnownAnswerVectorParity,
            expected_name: "known_answer_vector_parity",
        },
    ];

    // Act
    let unique: BTreeSet<&'static str> = ScalarHashConformanceCheck::ALL
        .iter()
        .copied()
        .map(ScalarHashConformanceCheck::name)
        .collect();
    let outcomes: Vec<(&'static str, &'static str, &'static str, &'static str)> = cases
        .into_iter()
        .map(|case| {
            (
                case.case_name,
                case.branch_tag,
                case.check.name(),
                case.expected_name,
            )
        })
        .collect();

    // Assert
    assert_eq!(ScalarHashConformanceCheck::ALL.len(), 10);
    assert_eq!(unique.len(), 10);
    for (case_name, branch_tag, actual_name, expected_name) in outcomes {
        assert_eq!(actual_name, expected_name, "{case_name} ({branch_tag})");
    }
} // scalar_hash_conformance_check_name_maps_all_ten_variants_to_distinct_spellings

/// Covers: CR-08, CR-10, BRANCH-PROPTEST-DOMAIN-TAG-STRATEGY
/// Contract: arb_scalar_hash_domain_tag emits shrinking valid ScalarHashDomainTag samples covering 1-byte min, 128-byte max, and interior visible ASCII lengths.
/// Arrange: seeded TestRunner (96 cases, failure_persistence None) over arb_scalar_hash_domain_tag().
/// Act: draw 96 samples, validate each via ScalarHashDomainTag::try_new, and record observed byte lengths.
/// Assert: runner completes Ok(()), every sample satisfies 1..=128 and 0x21..=0x7E, and min (1), max (128), and interior lengths are all observed.
#[test]
fn arb_scalar_hash_domain_tag_emits_valid_min_max_and_interior_visible_ascii_tags() {
    // Arrange
    let strategy = arb_scalar_hash_domain_tag();
    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: 96,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &TEST_STRATEGY_SEED),
    );
    let saw_min = Cell::new(false);
    let saw_max = Cell::new(false);
    let saw_interior = Cell::new(false);

    // Act
    let run_outcome = runner.run(&strategy, |sample| {
        let len = sample.byte_len();
        if !(1..=MAX_SCALAR_HASH_DOMAIN_TAG_BYTES).contains(&len) {
            return Err(TestCaseError::fail("generated tag length out of 1..=128"));
        }
        if sample
            .as_bytes()
            .iter()
            .any(|byte| !(0x21_u8..=0x7E_u8).contains(byte))
        {
            return Err(TestCaseError::fail(
                "generated tag byte outside 0x21..=0x7E",
            ));
        }
        let reparsed =
            ScalarHashDomainTag::try_new(build_scalar_hash_domain_tag_constructor_params(
                ScalarHashDomainTagConstructorParamsOverrides {
                    tag: Some(String::from(sample.as_str())),
                },
            ));
        if reparsed != Ok(sample) {
            return Err(TestCaseError::fail(
                "generated tag failed try_new round-trip",
            ));
        }
        if len == 1 {
            saw_min.set(true);
        } else if len == MAX_SCALAR_HASH_DOMAIN_TAG_BYTES {
            saw_max.set(true);
        } else {
            saw_interior.set(true);
        }
        Ok(())
    });

    // Assert
    assert_eq!(run_outcome, Ok(()));
    assert!(saw_min.get());
    assert!(saw_max.get());
    assert!(saw_interior.get());
} // arb_scalar_hash_domain_tag_emits_valid_min_max_and_interior_visible_ascii_tags

/// Covers: CR-08, CR-10, BRANCH-PROPTEST-SCALAR-ELEMENT-STRATEGY
/// Contract: arb_scalar_field_element emits shrinking valid ScalarFieldElement samples scoped to modulus_id covering 0, 1, r - 1, and interior [0, r) values.
/// Arrange: table of ModulusRow entries with seeded TestRunner instances (96 cases per modulus) across ScalarFieldModulusId::Bn254 and ScalarFieldModulusId::Bls12381.
/// Act: invoke arb_scalar_field_element(modulus_id), draw 96 samples per modulus, and record boundary hits (0, 1, r - 1, interior).
/// Assert: every runner completes Ok(()) with modulus_id bound and as_be_bytes() < modulus_id.modulus_be_bytes(), and 0, 1, r - 1, and interior values are observed for both moduli.
#[test]
fn arb_scalar_field_element_emits_valid_zero_one_upper_boundary_and_interior_elements() {
    // Arrange
    struct ModulusRow {
        case_name: &'static str,
        branch_tag: &'static str,
        modulus_id: ScalarFieldModulusId,
        expected_upper: [u8; SCALAR_FIELD_BYTE_LENGTH],
        runner: TestRunner,
    }
    let mut one_be = [0_u8; SCALAR_FIELD_BYTE_LENGTH];
    one_be[31] = 1_u8;
    let mut bn254_max = BN254_SCALAR_MODULUS_BE;
    bn254_max[31] = 0_u8;
    let mut bls_max = BLS12_381_SCALAR_MODULUS_BE;
    bls_max[31] = 0_u8;

    let rows = [
        ModulusRow {
            case_name: "bn254_scalar_element_strategy",
            branch_tag: "BRANCH-PROPTEST-SCALAR-ELEMENT-STRATEGY",
            modulus_id: ScalarFieldModulusId::Bn254,
            expected_upper: bn254_max,
            runner: TestRunner::new_with_rng(
                Config {
                    cases: 96,
                    failure_persistence: None,
                    ..Config::default()
                },
                TestRng::from_seed(RngAlgorithm::ChaCha, &TEST_STRATEGY_SEED),
            ),
        },
        ModulusRow {
            case_name: "bls12_381_scalar_element_strategy",
            branch_tag: "BRANCH-PROPTEST-SCALAR-ELEMENT-STRATEGY",
            modulus_id: ScalarFieldModulusId::Bls12381,
            expected_upper: bls_max,
            runner: TestRunner::new_with_rng(
                Config {
                    cases: 96,
                    failure_persistence: None,
                    ..Config::default()
                },
                TestRng::from_seed(RngAlgorithm::ChaCha, &TEST_STRATEGY_SEED),
            ),
        },
    ];

    // Act
    let outcomes = rows
        .into_iter()
        .map(|mut row| {
            let modulus_id = row.modulus_id;
            let expected_upper = row.expected_upper;
            let strategy = arb_scalar_field_element(modulus_id);
            let saw_zero = Cell::new(false);
            let saw_one = Cell::new(false);
            let saw_upper = Cell::new(false);
            let saw_interior = Cell::new(false);
            let run_outcome = row.runner.run(&strategy, |element| {
                if element.modulus_id() != modulus_id {
                    return Err(TestCaseError::fail("generated element modulus_id mismatch"));
                }
                let bytes = *element.as_be_bytes();
                if bytes >= modulus_id.modulus_be_bytes() {
                    return Err(TestCaseError::fail("generated element not reduced below r"));
                }
                if element.is_zero() {
                    saw_zero.set(true);
                } else if bytes == one_be {
                    saw_one.set(true);
                } else if bytes == expected_upper {
                    saw_upper.set(true);
                } else {
                    saw_interior.set(true);
                }
                Ok(())
            });
            (
                row.case_name,
                row.branch_tag,
                run_outcome,
                saw_zero.get(),
                saw_one.get(),
                saw_upper.get(),
                saw_interior.get(),
            )
        })
        .collect::<Vec<_>>();

    // Assert
    for (case_name, branch_tag, run_outcome, saw_zero, saw_one, saw_upper, saw_interior) in outcomes
    {
        assert_eq!(run_outcome, Ok(()), "{case_name} ({branch_tag})");
        assert!(saw_zero, "{case_name} ({branch_tag})");
        assert!(saw_one, "{case_name} ({branch_tag})");
        assert!(saw_upper, "{case_name} ({branch_tag})");
        assert!(saw_interior, "{case_name} ({branch_tag})");
    }
} // arb_scalar_field_element_emits_valid_zero_one_upper_boundary_and_interior_elements
