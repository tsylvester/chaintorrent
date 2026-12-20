//! Unit tests for `run_artifact_verifier_declaration_conformance`, `mock_run_artifact_verifier_declaration_conformance`, and seeded valid/malformed `proptest` strategies in [`super`].

#![allow(clippy::expect_used)]

use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

use super::mock_products::{
    ArtifactProvenanceBundleReceiptParamsOverrides,
    ArtifactVerifierDeclarationConformanceDepsOverrides,
    ArtifactVerifierDeclarationConformanceParamsOverrides,
    ArtifactVerifierDeclarationConformancePayloadOverrides,
    ArtifactVerifierDeclarationRegressionCaseOverrides,
    SignedArtifactBundleConstructorParamsOverrides, SignedArtifactBundleReceiptParamsOverrides,
    VerifiedArtifactAttestationReceiptParamsOverrides,
    build_artifact_provenance_bundle_receipt_params,
    build_artifact_verifier_declaration_conformance_deps,
    build_artifact_verifier_declaration_conformance_params,
    build_artifact_verifier_declaration_conformance_payload,
    build_artifact_verifier_declaration_regression_case, build_signed_artifact_bundle,
    build_signed_artifact_bundle_receipt_params,
    build_verified_artifact_attestation_receipt_params,
};
use super::{
    ArtifactVerifierConformanceCheck, ArtifactVerifierDeclarationConformanceError,
    ArtifactVerifierDeclarationConformanceFn, ArtifactVerifierProductSample, SignedArtifactBundle,
    SignedArtifactBundleFormDescriptor, arb_artifact_provenance_bundle,
    arb_malformed_artifact_provenance_bundle, arb_malformed_signed_artifact_bundle,
    arb_malformed_verified_artifact_attestation, arb_signed_artifact_bundle,
    arb_verified_artifact_attestation, mock_run_artifact_verifier_declaration_conformance,
    run_artifact_verifier_declaration_conformance,
};

/// Covers: SI-04, IC-02, XA-08, S30, BRANCH-CONFORMANCE-RUNNER-VALID-AND-MALFORMED-PASS
/// Contract: run_artifact_verifier_declaration_conformance verifies all persisted boundary fixtures and seeded valid/malformed proptest samples across all four conformance checks, and mock matches ArtifactVerifierDeclarationConformanceFn.
/// Arrange: default conformance deps, params with 4 seeded proptest cases per strategy across all four checks, and empty custom regression payload.
/// Act: invoke run_artifact_verifier_declaration_conformance, invoke mock_run_artifact_verifier_declaration_conformance via fn pointer, and sample union strategies.
/// Assert: conformance runner returns Ok with nonzero cases_verified, mock returns Ok(1), and union strategies produce valid/malformed samples that pass/fail decode_receipt.
#[test]
fn conformance_runner_verifies_valid_and_malformed_samples_across_all_products() {
    // Arrange
    let deps = build_artifact_verifier_declaration_conformance_deps(
        ArtifactVerifierDeclarationConformanceDepsOverrides,
    );
    let params = build_artifact_verifier_declaration_conformance_params(
        ArtifactVerifierDeclarationConformanceParamsOverrides {
            proptest_cases: Some(4),
            ..ArtifactVerifierDeclarationConformanceParamsOverrides::default()
        },
    );
    let payload = build_artifact_verifier_declaration_conformance_payload(
        ArtifactVerifierDeclarationConformancePayloadOverrides::default(),
    );
    let runner_fn: ArtifactVerifierDeclarationConformanceFn =
        run_artifact_verifier_declaration_conformance;
    let mock_fn: ArtifactVerifierDeclarationConformanceFn =
        mock_run_artifact_verifier_declaration_conformance;

    // Act
    let outcome = runner_fn(&deps, params.clone(), payload.clone())
        .expect("all valid and malformed artifact-verifier declaration samples conform");
    let mock_outcome = mock_fn(&deps, params, payload).expect("standalone mock returns Ok");

    let mut test_runner = TestRunner::new_with_rng(
        Config {
            cases: 1,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &[0x2A_u8; 32]),
    );
    let sample_bundle = arb_signed_artifact_bundle()
        .new_tree(&mut test_runner)
        .expect("bundle sample")
        .current();
    let sample_prov = arb_artifact_provenance_bundle()
        .new_tree(&mut test_runner)
        .expect("prov sample")
        .current();
    let sample_att = arb_verified_artifact_attestation()
        .new_tree(&mut test_runner)
        .expect("att sample")
        .current();
    let malformed_bundle = arb_malformed_signed_artifact_bundle(
        SignedArtifactBundleFormDescriptor::SigstoreCosignBundle,
    )
    .new_tree(&mut test_runner)
    .expect("malformed bundle sample")
    .current();
    let malformed_prov = arb_malformed_artifact_provenance_bundle(sample_prov.form_descriptor())
        .new_tree(&mut test_runner)
        .expect("malformed prov sample")
        .current();
    let malformed_att = arb_malformed_verified_artifact_attestation(sample_att.form_descriptor())
        .new_tree(&mut test_runner)
        .expect("malformed att sample")
        .current();

    // Assert
    assert!(outcome.cases_verified > 0);
    assert_eq!(mock_outcome.cases_verified, 1);
    assert!(
        sample_bundle
            .decode_receipt(build_signed_artifact_bundle_receipt_params(
                SignedArtifactBundleReceiptParamsOverrides {
                    accepted_form: Some(sample_bundle.form_descriptor()),
                },
            ))
            .is_ok()
    );
    assert!(
        sample_prov
            .decode_receipt(build_artifact_provenance_bundle_receipt_params(
                ArtifactProvenanceBundleReceiptParamsOverrides {
                    accepted_form: Some(sample_prov.form_descriptor()),
                },
            ))
            .is_ok()
    );
    assert!(
        sample_att
            .decode_receipt(build_verified_artifact_attestation_receipt_params(
                VerifiedArtifactAttestationReceiptParamsOverrides {
                    accepted_form: Some(sample_att.form_descriptor()),
                },
            ))
            .is_ok()
    );
    assert!(
        malformed_bundle
            .decode_receipt(build_signed_artifact_bundle_receipt_params(
                SignedArtifactBundleReceiptParamsOverrides {
                    accepted_form: Some(malformed_bundle.form_descriptor()),
                },
            ))
            .is_err()
    );
    assert!(
        malformed_prov
            .decode_receipt(build_artifact_provenance_bundle_receipt_params(
                ArtifactProvenanceBundleReceiptParamsOverrides {
                    accepted_form: Some(malformed_prov.form_descriptor()),
                },
            ))
            .is_err()
    );
    assert!(
        malformed_att
            .decode_receipt(build_verified_artifact_attestation_receipt_params(
                VerifiedArtifactAttestationReceiptParamsOverrides {
                    accepted_form: Some(malformed_att.form_descriptor()),
                },
            ))
            .is_err()
    );
} // conformance_runner_verifies_valid_and_malformed_samples_across_all_products

/// Covers: SI-04, IC-02, XA-08, S30, BRANCH-CONFORMANCE-RUNNER-VIOLATION-DETECTED
/// Contract: run_artifact_verifier_declaration_conformance halts with ValidSampleDecodeFailed when a malformed sample is passed under ValidRoundTrip and MalformedSampleAccepted when a valid sample is passed under MalformedRejected.
/// Arrange: one malformed SignedArtifactBundle tagged ValidRoundTrip and one valid SignedArtifactBundle tagged MalformedRejected.
/// Act: execute run_artifact_verifier_declaration_conformance on each violating regression payload.
/// Assert: returns Err(ValidSampleDecodeFailed) and Err(MalformedSampleAccepted) with non-empty Display diagnostics.
#[test]
fn conformance_runner_reports_typed_violations_on_mismatched_regression_cases() {
    // Arrange
    let deps = build_artifact_verifier_declaration_conformance_deps(
        ArtifactVerifierDeclarationConformanceDepsOverrides,
    );
    let params = build_artifact_verifier_declaration_conformance_params(
        ArtifactVerifierDeclarationConformanceParamsOverrides {
            proptest_cases: Some(1),
            ..ArtifactVerifierDeclarationConformanceParamsOverrides::default()
        },
    );
    let malformed_as_valid = build_artifact_verifier_declaration_regression_case(
        ArtifactVerifierDeclarationRegressionCaseOverrides {
            check: Some(ArtifactVerifierConformanceCheck::ValidRoundTrip),
            sample: Some(ArtifactVerifierProductSample::SignedBundle(
                SignedArtifactBundle {
                    form_descriptor: SignedArtifactBundleFormDescriptor::SigstoreCosignBundle,
                    encoding: Vec::new(),
                },
            )),
        },
    );
    let valid_as_malformed = build_artifact_verifier_declaration_regression_case(
        ArtifactVerifierDeclarationRegressionCaseOverrides {
            check: Some(ArtifactVerifierConformanceCheck::MalformedRejected),
            sample: Some(ArtifactVerifierProductSample::SignedBundle(
                build_signed_artifact_bundle(
                    SignedArtifactBundleConstructorParamsOverrides::default(),
                ),
            )),
        },
    );

    // Act
    let decode_violation = run_artifact_verifier_declaration_conformance(
        &deps,
        params.clone(),
        build_artifact_verifier_declaration_conformance_payload(
            ArtifactVerifierDeclarationConformancePayloadOverrides {
                regression_cases: Some(vec![malformed_as_valid.clone()]),
            },
        ),
    )
    .expect_err("malformed sample under ValidRoundTrip must fail");
    let accepted_violation = run_artifact_verifier_declaration_conformance(
        &deps,
        params,
        build_artifact_verifier_declaration_conformance_payload(
            ArtifactVerifierDeclarationConformancePayloadOverrides {
                regression_cases: Some(vec![valid_as_malformed.clone()]),
            },
        ),
    )
    .expect_err("valid sample under MalformedRejected must fail");

    // Assert
    assert_eq!(
        decode_violation,
        ArtifactVerifierDeclarationConformanceError::ValidSampleDecodeFailed {
            check: ArtifactVerifierConformanceCheck::ValidRoundTrip,
            minimized_regression: malformed_as_valid,
            error: super::ArtifactVerifierDeclarationError::EmptyProductEncoding,
        }
    );
    assert_eq!(
        accepted_violation,
        ArtifactVerifierDeclarationConformanceError::MalformedSampleAccepted {
            check: ArtifactVerifierConformanceCheck::MalformedRejected,
            minimized_regression: valid_as_malformed,
        }
    );
    assert!(!decode_violation.to_string().is_empty());
    assert!(!accepted_violation.to_string().is_empty());
} // conformance_runner_reports_typed_violations_on_mismatched_regression_cases
