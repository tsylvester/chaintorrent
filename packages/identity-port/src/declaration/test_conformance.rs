//! Unit tests for [`run_identity_declaration_conformance`] regression replay, seeded strategy verification, and violation detection.

use std::collections::BTreeSet;
use std::error::Error;

use super::interface_conformance::{
    IdentityDeclarationConformanceCheck, IdentityDeclarationConformanceError,
    IdentityDeclarationConformanceFn, IdentityDeclarationProductSample,
};
use super::interface_error::IdentityDeclarationError;
use super::interface_products::PublisherAuthorityBindingProduct;
use super::mock::{
    PublisherAuthorityBindingConstructorParamsOverrides, build_publisher_authority_binding_product,
};
use super::mock_conformance::{
    IdentityDeclarationConformanceDepsOverrides, IdentityDeclarationConformanceParamsOverrides,
    IdentityDeclarationConformancePayloadOverrides, IdentityDeclarationRegressionCaseOverrides,
    build_identity_declaration_conformance_deps, build_identity_declaration_conformance_params,
    build_identity_declaration_conformance_payload, build_identity_declaration_regression_case,
    mock_run_identity_declaration_conformance,
};
use super::mock_conformance_runner::run_identity_declaration_conformance;

/// Covers: IW-01, IW-03, PC-01, PC-02, S42, BRANCH-CONFORMANCE-REGRESSION-REPLAY-AND-SEEDED-VALID
/// Contract: run_identity_declaration_conformance replays all persisted regression fixtures and verifies all seeded valid and malformed strategies across all three owned products.
/// Arrange: default conformance deps, deterministic seeded params (proptest_cases = 4), and persisted regression payload, plus function-pointer check for mock_run_identity_declaration_conformance.
/// Act: invoke run_identity_declaration_conformance and mock_run_identity_declaration_conformance.
/// Assert: returns Ok summarizing all seven IdentityDeclarationConformanceCheck variants with verified regression and sample counts.
#[test]
fn conformance_runner_passes_regression_replay_and_seeded_strategies()
-> Result<(), IdentityDeclarationConformanceError> {
    // Arrange
    let runner_fn: IdentityDeclarationConformanceFn = run_identity_declaration_conformance;
    let mock_fn: IdentityDeclarationConformanceFn = mock_run_identity_declaration_conformance;
    let deps =
        build_identity_declaration_conformance_deps(IdentityDeclarationConformanceDepsOverrides);
    let params = build_identity_declaration_conformance_params(
        IdentityDeclarationConformanceParamsOverrides {
            proptest_cases: Some(4),
            ..Default::default()
        },
    );
    let payload = build_identity_declaration_conformance_payload(
        IdentityDeclarationConformancePayloadOverrides::default(),
    );
    let expected_regressions = payload.regression_cases.len();

    // Act
    let mock_summary = mock_fn(&deps, params, payload.clone())?;
    let summary = runner_fn(&deps, params, payload)?;

    // Assert
    assert_eq!(mock_summary.regression_cases_verified, expected_regressions);
    assert_eq!(
        summary.verified_checks,
        BTreeSet::from(IdentityDeclarationConformanceCheck::ALL)
    );
    assert_eq!(summary.regression_cases_verified, expected_regressions);
    assert!(summary.samples_verified > expected_regressions);
    Ok(())
} // conformance_runner_passes_regression_replay_and_seeded_strategies

/// Covers: PC-01, S42, BRANCH-CONFORMANCE-VIOLATION-DETECTED
/// Contract: run_identity_declaration_conformance fails closed with boxed minimized regression cases when a valid regression fixture fails decode or a malformed/empty regression fixture is accepted.
/// Arrange: three failing regression payloads: corrupt sample under ValidRoundTrip, valid sample under MalformedRefusal, and valid sample under EmptyOrUnsupportedVersionRefused.
/// Act: invoke run_identity_declaration_conformance on each failing payload and inspect Error::source() and Display.
/// Assert: returns ValidSampleDecodeFailed (Some(source)), MalformedSampleAccepted (None source), and EmptyOrUnsupportedVersionAccepted (None source) with exact boxed regression cases.
#[test]
fn conformance_runner_detects_valid_decode_and_malformed_acceptance_violations() {
    // Arrange
    let deps =
        build_identity_declaration_conformance_deps(IdentityDeclarationConformanceDepsOverrides);
    let params = build_identity_declaration_conformance_params(
        IdentityDeclarationConformanceParamsOverrides {
            proptest_cases: Some(1),
            ..Default::default()
        },
    );
    let valid_pub = build_publisher_authority_binding_product(
        PublisherAuthorityBindingConstructorParamsOverrides::default(),
    );
    let bad_valid_case =
        build_identity_declaration_regression_case(IdentityDeclarationRegressionCaseOverrides {
            check: Some(IdentityDeclarationConformanceCheck::PublisherBindingValidRoundTrip),
            sample: Some(IdentityDeclarationProductSample::PublisherBinding(
                PublisherAuthorityBindingProduct {
                    form_descriptor: valid_pub.form_descriptor,
                    encoding: Vec::new(),
                },
            )),
        });
    let accepted_malformed_case =
        build_identity_declaration_regression_case(IdentityDeclarationRegressionCaseOverrides {
            check: Some(IdentityDeclarationConformanceCheck::PublisherBindingMalformedRefusal),
            sample: Some(IdentityDeclarationProductSample::PublisherBinding(
                valid_pub.clone(),
            )),
        });
    let accepted_empty_ver_case =
        build_identity_declaration_regression_case(IdentityDeclarationRegressionCaseOverrides {
            check: Some(IdentityDeclarationConformanceCheck::EmptyOrUnsupportedVersionRefused),
            sample: Some(IdentityDeclarationProductSample::PublisherBinding(
                valid_pub,
            )),
        });

    // Act
    let r_valid_fail = run_identity_declaration_conformance(
        &deps,
        params,
        build_identity_declaration_conformance_payload(
            IdentityDeclarationConformancePayloadOverrides {
                regression_cases: Some(vec![bad_valid_case.clone()]),
            },
        ),
    );
    let r_malformed_accept = run_identity_declaration_conformance(
        &deps,
        params,
        build_identity_declaration_conformance_payload(
            IdentityDeclarationConformancePayloadOverrides {
                regression_cases: Some(vec![accepted_malformed_case.clone()]),
            },
        ),
    );
    let r_empty_ver_accept = run_identity_declaration_conformance(
        &deps,
        params,
        build_identity_declaration_conformance_payload(
            IdentityDeclarationConformancePayloadOverrides {
                regression_cases: Some(vec![accepted_empty_ver_case.clone()]),
            },
        ),
    );

    // Assert
    let expected_valid_fail = IdentityDeclarationConformanceError::ValidSampleDecodeFailed {
        check: IdentityDeclarationConformanceCheck::PublisherBindingValidRoundTrip,
        minimized_regression: Box::new(bad_valid_case),
        error: IdentityDeclarationError::EmptyProductEncoding,
    };
    assert!(expected_valid_fail.source().is_some());
    assert!(!expected_valid_fail.to_string().is_empty());
    assert_eq!(r_valid_fail, Err(expected_valid_fail));

    let expected_malformed = IdentityDeclarationConformanceError::MalformedSampleAccepted {
        check: IdentityDeclarationConformanceCheck::PublisherBindingMalformedRefusal,
        minimized_regression: Box::new(accepted_malformed_case),
    };
    assert!(expected_malformed.source().is_none());
    assert!(!expected_malformed.to_string().is_empty());
    assert_eq!(r_malformed_accept, Err(expected_malformed));

    let expected_empty_ver =
        IdentityDeclarationConformanceError::EmptyOrUnsupportedVersionAccepted {
            check: IdentityDeclarationConformanceCheck::EmptyOrUnsupportedVersionRefused,
            minimized_regression: Box::new(accepted_empty_ver_case),
        };
    assert!(expected_empty_ver.source().is_none());
    assert!(!expected_empty_ver.to_string().is_empty());
    assert_eq!(r_empty_ver_accept, Err(expected_empty_ver));
} // conformance_runner_detects_valid_decode_and_malformed_acceptance_violations
