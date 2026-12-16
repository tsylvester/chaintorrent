//! Unit tests proving the four-slot [`super::run_hashing_declaration_form_conformance`] runner over valid,
//! empty, unsupported-version, malformed, and single-use recovery cases.

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use super::{
    HashingByteInputFormOverrides, HashingByteInputProduct, HashingByteInputRole,
    HashingFormConformanceCaseSubject, HashingFormConformanceCheck, HashingFormConformanceError,
    HashingFormConformanceParamsOverrides, HashingFormConformancePayloadOverrides,
    HashingFormConformanceRegressionCaseOverrides, HashingSingleUseInputProduct,
    build_hashing_byte_input_form, build_hashing_byte_input_product,
    build_hashing_form_conformance_deps, build_hashing_form_conformance_params,
    build_hashing_form_conformance_payload, build_hashing_form_conformance_regression_case,
    build_hashing_single_use_input_form, build_hashing_single_use_input_product,
    mock_run_hashing_declaration_form_conformance, run_hashing_declaration_form_conformance,
};

/// Covers: CR-02, CR-11, PR-02, BRANCH-CONFORMANCE-ALL-FORMS-VERIFIED
/// Contract: run_hashing_declaration_form_conformance verifies persisted regression fixtures, boundary samples, empty/unsupported-version refusals, seeded proptest valid/malformed samples, and single-use recovery across all nine product wrappers.
/// Arrange: built HashingFormConformanceDeps, seeded HashingFormConformanceParams (proptest_cases: 2), and default persisted regression payload.
/// Act: execute run_hashing_declaration_form_conformance and mock_run_hashing_declaration_form_conformance.
/// Assert: real runner returns Ok with cases_verified > 100 and function mock returns Ok with built default cases_verified == 1.
#[test]
fn form_conformance_runner_verifies_all_nine_product_families() {
    // Arrange
    let deps = build_hashing_form_conformance_deps(Default::default());
    let params = build_hashing_form_conformance_params(HashingFormConformanceParamsOverrides {
        proptest_cases: Some(2),
        seed: None,
    });
    let payload = build_hashing_form_conformance_payload(Default::default());
    let mock_payload = build_hashing_form_conformance_payload(Default::default());

    // Act
    let real_outcome = run_hashing_declaration_form_conformance(&deps, params, payload);
    let mock_outcome = mock_run_hashing_declaration_form_conformance(&deps, params, mock_payload);

    // Assert
    let verified = real_outcome.expect("all nine hashing product families must pass conformance");
    assert!(verified.cases_verified > 100);
    assert_eq!(
        mock_outcome.expect("mock runner succeeds").cases_verified,
        1
    );
} // form_conformance_runner_verifies_all_nine_product_families

/// Covers: CR-02, CR-11, BRANCH-CONFORMANCE-REGRESSION-OR-GENERATED-FAILURE
/// Contract: run_hashing_declaration_form_conformance halts immediately with HashingFormConformanceError naming the failing HashingFormConformanceCheck when any persisted regression fixture violates round-trip or refusal expectations.
/// Arrange: five persisted regression payloads covering ValidFormRoundTrip and MalformedPayloadDenied violations across ByteInput and SingleUseInput subjects.
/// Act: execute run_hashing_declaration_form_conformance on each failing regression payload.
/// Assert: each invocation returns Err(HashingFormConformanceError) with the exact expected failed_check and case label detail.
#[test]
fn form_conformance_runner_reports_exact_failed_check_on_regression_violations() {
    // Arrange
    let deps = build_hashing_form_conformance_deps(Default::default());
    let params = build_hashing_form_conformance_params(Default::default());
    let byte_form = build_hashing_byte_input_form(Default::default());
    let other_byte_form = build_hashing_byte_input_form(HashingByteInputFormOverrides {
        input_role: Some(HashingByteInputRole::DomainMessage),
        max_payload_bytes: None,
    });
    let su_form = build_hashing_single_use_input_form(Default::default());

    let cases: Vec<(
        &str,
        super::HashingFormConformanceRegressionCase,
        HashingFormConformanceError,
    )> = vec![
        (
            "expected_valid_fails_decode",
            build_hashing_form_conformance_regression_case(
                HashingFormConformanceRegressionCaseOverrides {
                    case_label: Some(String::from("bad_valid_round_trip")),
                    expect_valid: Some(true),
                    subject: Some(HashingFormConformanceCaseSubject::ByteInput {
                        accepted_form: other_byte_form,
                        product: build_hashing_byte_input_product(Default::default()),
                    }),
                },
            ),
            HashingFormConformanceError {
                failed_check: HashingFormConformanceCheck::ValidFormRoundTrip,
                detail: String::from(
                    "bad_valid_round_trip: expected valid decode, got hashing product form descriptor does not match accepted form",
                ),
            },
        ),
        (
            "valid_product_marked_expect_refusal_with_v1_tag",
            build_hashing_form_conformance_regression_case(
                HashingFormConformanceRegressionCaseOverrides {
                    case_label: Some(String::from("unexpected_valid_v1")),
                    expect_valid: Some(false),
                    subject: Some(HashingFormConformanceCaseSubject::ByteInput {
                        accepted_form: byte_form,
                        product: build_hashing_byte_input_product(Default::default()),
                    }),
                },
            ),
            HashingFormConformanceError {
                failed_check: HashingFormConformanceCheck::MalformedPayloadDenied,
                detail: String::from("unexpected_valid_v1: expected refusal, got Ok"),
            },
        ),
        (
            "valid_single_use_marked_expect_refusal",
            build_hashing_form_conformance_regression_case(
                HashingFormConformanceRegressionCaseOverrides {
                    case_label: Some(String::from("unexpected_single_use_ok")),
                    expect_valid: Some(false),
                    subject: Some(HashingFormConformanceCaseSubject::SingleUseInput {
                        accepted_form: su_form,
                        product: build_hashing_single_use_input_product(Default::default()),
                    }),
                },
            ),
            HashingFormConformanceError {
                failed_check: HashingFormConformanceCheck::MalformedPayloadDenied,
                detail: String::from(
                    "unexpected_single_use_ok: malformed single-use product unexpectedly decoded",
                ),
            },
        ),
        (
            "empty_encoding_marked_expect_valid",
            build_hashing_form_conformance_regression_case(
                HashingFormConformanceRegressionCaseOverrides {
                    case_label: Some(String::from("empty_expected_valid")),
                    expect_valid: Some(true),
                    subject: Some(HashingFormConformanceCaseSubject::ByteInput {
                        accepted_form: byte_form,
                        product: HashingByteInputProduct {
                            form: byte_form,
                            canonical_bytes: Vec::new(),
                        },
                    }),
                },
            ),
            HashingFormConformanceError {
                failed_check: HashingFormConformanceCheck::ValidFormRoundTrip,
                detail: String::from(
                    "empty_expected_valid: expected valid decode, got hashing product canonical encoding must not be empty",
                ),
            },
        ),
        (
            "single_use_empty_marked_expect_valid",
            build_hashing_form_conformance_regression_case(
                HashingFormConformanceRegressionCaseOverrides {
                    case_label: Some(String::from("su_empty_expected_valid")),
                    expect_valid: Some(true),
                    subject: Some(HashingFormConformanceCaseSubject::SingleUseInput {
                        accepted_form: su_form,
                        product: HashingSingleUseInputProduct {
                            form: su_form,
                            header_bytes: Vec::new(),
                            custodied_wrapper: super::mock::build_single_use_wrapper_for_form(
                                su_form.single_use_form,
                            ),
                        },
                    }),
                },
            ),
            HashingFormConformanceError {
                failed_check: HashingFormConformanceCheck::ValidFormRoundTrip,
                detail: String::from(
                    "su_empty_expected_valid: expected valid decode_receipt, got hashing product canonical encoding must not be empty",
                ),
            },
        ),
    ];

    // Act
    let mut outcomes = Vec::with_capacity(cases.len());
    for (row_name, reg_case, expected_error) in cases {
        let payload =
            build_hashing_form_conformance_payload(HashingFormConformancePayloadOverrides {
                regression_cases: Some(vec![reg_case]),
            });
        let outcome = run_hashing_declaration_form_conformance(&deps, params, payload);
        outcomes.push((row_name, expected_error, outcome));
    }

    // Assert
    for (row_name, expected_error, outcome) in outcomes {
        assert_eq!(
            outcome,
            Err(expected_error),
            "{row_name}: unexpected conformance error"
        );
    }
} // form_conformance_runner_reports_exact_failed_check_on_regression_violations
