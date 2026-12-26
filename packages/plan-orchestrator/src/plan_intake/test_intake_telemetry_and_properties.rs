//! Unit tests proving persisted regression replay and `proptest` malformed-intake shrinking coverage for [`super`].

#![allow(clippy::expect_used)]

use proptest::test_runner::TestRunner;

use crate::error::OrchestratorRecoveryAction;

use super::admit_plan_document;
use super::mock::{
    AdmitPlanDocumentDepsOverrides, AdmitPlanDocumentParamsOverrides,
    AdmitPlanDocumentPayloadOverrides, AdmittedPlanDocumentOverrides,
    build_admit_plan_document_deps, build_admit_plan_document_params,
    build_admit_plan_document_payload, build_admitted_plan_document,
};
use super::mock_generators::{
    generate_malformed_plan_document_inputs, malformed_plan_document_input_strategy,
    persisted_plan_intake_regression_inputs, plan_intake_proptest_config,
};
use super::mock_render::render_admitted_plan_document_json_for_test;

/// Covers: XA-01@v2, IC-05@v2, IC-09@v2, BRANCH-INTAKE-ADMITTED@v2, BRANCH-INTAKE-BYTE-CEILING-EXCEEDED@v2, BRANCH-INTAKE-JSON-SYNTAX-INVALID@v2, BRANCH-INTAKE-DUPLICATE-JSON-KEY@v2
/// Contract: every persisted malformed regression fixture, deterministic seeded malformed input, and shrinking proptest strategy input is refused fail-closed by admit_plan_document with FixPlanDocumentAndRetry, while the canonical rendered default document admits cleanly.
/// Arrange: persisted_plan_intake_regression_inputs(), generate_malformed_plan_document_inputs(0x5EED), malformed_plan_document_input_strategy(), and render_admitted_plan_document_json_for_test over the default built document.
/// Act: replay persisted fixtures first, replay seeded malformed samples, run TestRunner over malformed_plan_document_input_strategy(), and admit the rendered valid plan.
/// Assert: every malformed input returns Err(ConfigurationRefusal) with FixPlanDocumentAndRetry and non-empty Display; rendered valid plan returns Ok(AdmittedPlanDocument).
#[test]
fn persisted_regressions_and_proptest_malformed_inputs_always_fail_closed() {
    // Arrange
    let deps = build_admit_plan_document_deps(AdmitPlanDocumentDepsOverrides::default());
    let regressions = persisted_plan_intake_regression_inputs();
    let seeded = generate_malformed_plan_document_inputs(0x0000_0000_005E_ED01);
    let valid_doc = build_admitted_plan_document(AdmittedPlanDocumentOverrides::default());
    let valid_json = render_admitted_plan_document_json_for_test(&valid_doc);
    let standard = build_admit_plan_document_params(AdmitPlanDocumentParamsOverrides::default());
    let mut runner = TestRunner::new(plan_intake_proptest_config(file!()));

    // Act
    let regression_outcomes: Vec<_> = regressions
        .into_iter()
        .map(|sample| {
            let outcome = admit_plan_document(
                &deps,
                sample.params,
                build_admit_plan_document_payload(
                    &sample.raw_bytes,
                    AdmitPlanDocumentPayloadOverrides::default(),
                ),
            );
            (sample.label, outcome)
        })
        .collect();

    let seeded_outcomes: Vec<_> = seeded
        .into_iter()
        .map(|sample| {
            let outcome = admit_plan_document(
                &deps,
                sample.params,
                build_admit_plan_document_payload(
                    &sample.raw_bytes,
                    AdmitPlanDocumentPayloadOverrides::default(),
                ),
            );
            (sample.label, outcome)
        })
        .collect();

    let strategy = malformed_plan_document_input_strategy();
    let prop_outcome = runner.run(&strategy, |sample| {
        let result = admit_plan_document(
            &deps,
            sample.params,
            build_admit_plan_document_payload(
                &sample.raw_bytes,
                AdmitPlanDocumentPayloadOverrides::default(),
            ),
        );
        proptest::prop_assert!(result.is_err());
        if let Err(refusal) = result {
            proptest::prop_assert_eq!(
                refusal.recovery_action(),
                OrchestratorRecoveryAction::FixPlanDocumentAndRetry
            );
        }
        Ok(())
    });

    let admitted_result = admit_plan_document(
        &deps,
        standard,
        build_admit_plan_document_payload(
            valid_json.as_bytes(),
            AdmitPlanDocumentPayloadOverrides::default(),
        ),
    );

    // Assert
    assert!(!regression_outcomes.is_empty());
    for (label, outcome) in regression_outcomes {
        let refusal =
            outcome.expect_err(&format!("persisted regression '{label}' must fail closed"));
        assert_eq!(
            refusal.recovery_action(),
            OrchestratorRecoveryAction::FixPlanDocumentAndRetry
        );
        assert!(!refusal.to_string().is_empty());
    }

    for (label, outcome) in seeded_outcomes {
        let refusal = outcome.expect_err(&format!("seeded malformed '{label}' must fail closed"));
        assert_eq!(
            refusal.recovery_action(),
            OrchestratorRecoveryAction::FixPlanDocumentAndRetry
        );
    }

    assert!(prop_outcome.is_ok(), "proptest failed: {prop_outcome:?}");

    let admitted = admitted_result.expect("canonical rendered plan must admit");
    assert_eq!(admitted.plan_name(), valid_doc.plan_name());
} // persisted_regressions_and_proptest_malformed_inputs_always_fail_closed
