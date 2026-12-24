//! Unit tests proving `plan_intake` `tracing` instrumentation exclusively via `telemetry_capture::capture` plus persisted regression replay and `proptest` malformed-intake shrinking coverage.

#![allow(clippy::expect_used)]

use proptest::test_runner::TestRunner;
use telemetry_capture::capture::{ArmCaptureParamsOverrides, arm, build_arm_capture_params};

use crate::error::OrchestratorRecoveryAction;

use super::admit_plan_document;
use super::interface::MIN_PLAN_DOCUMENT_BYTE_CEILING;
use super::mock::{
    AdmitPlanDocumentDepsOverrides, AdmitPlanDocumentParamsOverrides,
    AdmitPlanDocumentPayloadOverrides, AdmittedPlanDocumentOverrides,
    PlanDocumentByteCeilingParamsOverrides, build_admit_plan_document_deps,
    build_admit_plan_document_params, build_admit_plan_document_payload,
    build_admitted_plan_document, build_plan_document_byte_ceiling,
};
use super::mock_generators::{
    generate_malformed_plan_document_inputs, malformed_plan_document_input_strategy,
    persisted_plan_intake_regression_inputs, plan_intake_proptest_config,
};
use super::mock_render::render_admitted_plan_document_json_for_test;

const INTAKE_TELEMETRY_TARGET: &str = "plan_orchestrator::plan_intake";

/// Covers: XA-01, IC-05, BRANCH-INTAKE-ADMITTED
/// Contract: admit_plan_document runs inside an INFO span "admit_plan_document" and emits a secret-free INFO admission event carrying admitted_byte_length, schema_version, stage_count, and edge_count without logging raw JSON bytes or parameter values.
/// Arrange: a valid canonical v1 JSON document containing a distinct parameter-value sentinel string, armed telemetry_capture::capture targeting "plan_orchestrator::plan_intake".
/// Act: invoke admit_plan_document while capture is armed and finish the guard.
/// Assert: one INFO span "admit_plan_document" (enter_count == 1, exit_count == 1) and one INFO admission event linked to that span record exact byte length, schema_version == "v1", stage_count == "1", edge_count == "0", and zero occurrences of raw JSON or parameter-value text.
#[test]
fn admit_plan_document_emits_secret_free_span_and_admission_event() {
    // Arrange
    let sentinel_param = "secret_like_param_value_never_logged";
    let raw_json = format!(
        r#"{{"schema_version":"v1","plan_name":"obs_plan","stages":[{{"stage_id":"stage_obs","family":"chain","member":"base","parameters":{{"note":"{sentinel_param}"}}}}],"edges":[]}}"#
    );
    let deps = build_admit_plan_document_deps(AdmitPlanDocumentDepsOverrides::default());
    let params = build_admit_plan_document_params(AdmitPlanDocumentParamsOverrides::default());
    let payload = build_admit_plan_document_payload(
        raw_json.as_bytes(),
        AdmitPlanDocumentPayloadOverrides::default(),
    );
    let guard = arm(build_arm_capture_params(ArmCaptureParamsOverrides {
        targets: Some(vec![INTAKE_TELEMETRY_TARGET.to_owned()]),
        max_records: Some(16),
    }));

    // Act
    let admitted = admit_plan_document(&deps, params, payload).expect("valid plan must admit");
    let captured = guard.finish();

    // Assert
    assert_eq!(admitted.stages().len(), 1);
    assert_eq!(captured.spans.len(), 1);
    let span = &captured.spans[0];
    assert_eq!(span.name, "admit_plan_document");
    assert_eq!(span.level, tracing::Level::INFO);
    assert_eq!(span.enter_count, 1);
    assert_eq!(span.exit_count, 1);
    assert_eq!(captured.events.len(), 1);
    let event = &captured.events[0];
    assert_eq!(event.level, tracing::Level::INFO);
    assert_eq!(event.parent_span_id, Some(span.id));
    assert_eq!(
        event.field("admitted_byte_length"),
        Some(raw_json.len().to_string().as_str())
    );
    assert_eq!(event.field("schema_version"), Some("v1"));
    assert_eq!(event.field("stage_count"), Some("1"));
    assert_eq!(event.field("edge_count"), Some("0"));
    for value in event.fields.values() {
        assert!(!value.contains(sentinel_param));
        assert!(!value.contains("{\"schema_version\""));
    }
} // admit_plan_document_emits_secret_free_span_and_admission_event

/// Covers: XA-01, BRANCH-INTAKE-BYTE-CEILING-EXCEEDED, BRANCH-INTAKE-UNKNOWN-MEMBER, BRANCH-INTAKE-DUPLICATE-JSON-KEY
/// Contract: reached-bound refusals emit a WARN event naming the governing byte_ceiling setting, and refusal events record typed section/family/recovery_action identifiers without leaking untrusted spellings or raw JSON bytes.
/// Arrange: an oversized buffer under Minimum ceiling, an unknown-member document carrying a sentinel spelling, and a duplicate-key document, captured via telemetry_capture::capture.
/// Act: call admit_plan_document on each refusal case under an armed capture guard and inspect recorded events.
/// Assert: byte-ceiling refusal logs setting == "byte_ceiling" and recovery_action; unknown-member logs family == "chain", recovery_action, and omits sentinel spelling; duplicate-key logs section == "root_object" and recovery_action.
#[test]
fn admit_plan_document_emits_reached_bound_and_secret_free_refusal_events() {
    // Arrange
    let deps = build_admit_plan_document_deps(AdmitPlanDocumentDepsOverrides::default());
    let min_params = build_admit_plan_document_params(AdmitPlanDocumentParamsOverrides {
        byte_ceiling: Some(build_plan_document_byte_ceiling(
            PlanDocumentByteCeilingParamsOverrides {
                max_bytes: Some(MIN_PLAN_DOCUMENT_BYTE_CEILING),
            },
        )),
        admitted_versions: None,
    });
    let standard = build_admit_plan_document_params(AdmitPlanDocumentParamsOverrides::default());
    let oversized = vec![b'a'; MIN_PLAN_DOCUMENT_BYTE_CEILING.saturating_add(1)];
    let sentinel_member = "untrusted_member_sentinel_xyz";
    let unknown_member_json = format!(
        r#"{{"schema_version":"v1","plan_name":"p","stages":[{{"stage_id":"s","family":"chain","member":"{sentinel_member}","parameters":{{}}}}],"edges":[]}}"#
    );
    let dup_key_json = br#"{"schema_version":"v1","schema_version":"v1","plan_name":"p","stages":[{"stage_id":"s","family":"chain","member":"base","parameters":{}}],"edges":[]}"#;

    // Act
    let ceiling_guard = arm(build_arm_capture_params(ArmCaptureParamsOverrides {
        targets: Some(vec![INTAKE_TELEMETRY_TARGET.to_owned()]),
        max_records: Some(8),
    }));
    let _ = admit_plan_document(
        &deps,
        min_params,
        build_admit_plan_document_payload(&oversized, AdmitPlanDocumentPayloadOverrides::default()),
    )
    .expect_err("oversized must fail");
    let ceiling_telemetry = ceiling_guard.finish();

    let member_guard = arm(build_arm_capture_params(ArmCaptureParamsOverrides {
        targets: Some(vec![INTAKE_TELEMETRY_TARGET.to_owned()]),
        max_records: Some(8),
    }));
    let _ = admit_plan_document(
        &deps,
        standard.clone(),
        build_admit_plan_document_payload(
            unknown_member_json.as_bytes(),
            AdmitPlanDocumentPayloadOverrides::default(),
        ),
    )
    .expect_err("unknown member must fail");
    let member_telemetry = member_guard.finish();

    let dup_guard = arm(build_arm_capture_params(ArmCaptureParamsOverrides {
        targets: Some(vec![INTAKE_TELEMETRY_TARGET.to_owned()]),
        max_records: Some(8),
    }));
    let _ = admit_plan_document(
        &deps,
        standard,
        build_admit_plan_document_payload(
            dup_key_json,
            AdmitPlanDocumentPayloadOverrides::default(),
        ),
    )
    .expect_err("duplicate key must fail");
    let dup_telemetry = dup_guard.finish();

    // Assert
    assert_eq!(ceiling_telemetry.events.len(), 1);
    let ceiling_ev = &ceiling_telemetry.events[0];
    assert_eq!(ceiling_ev.level, tracing::Level::WARN);
    assert_eq!(ceiling_ev.field("setting"), Some("byte_ceiling"));
    assert_eq!(
        ceiling_ev.field("recovery_action"),
        Some(OrchestratorRecoveryAction::FixPlanDocumentAndRetry.name())
    );

    assert_eq!(member_telemetry.events.len(), 1);
    let member_ev = &member_telemetry.events[0];
    assert_eq!(member_ev.level, tracing::Level::WARN);
    assert_eq!(member_ev.field("family"), Some("chain"));
    assert_eq!(
        member_ev.field("recovery_action"),
        Some(OrchestratorRecoveryAction::FixPlanDocumentAndRetry.name())
    );
    for value in member_ev.fields.values() {
        assert!(!value.contains(sentinel_member));
    }

    assert_eq!(dup_telemetry.events.len(), 1);
    let dup_ev = &dup_telemetry.events[0];
    assert_eq!(dup_ev.level, tracing::Level::WARN);
    assert_eq!(dup_ev.field("section"), Some("root_object"));
    assert_eq!(
        dup_ev.field("recovery_action"),
        Some(OrchestratorRecoveryAction::FixPlanDocumentAndRetry.name())
    );
} // admit_plan_document_emits_reached_bound_and_secret_free_refusal_events

/// Covers: XA-01, IC-05, IC-09, BRANCH-INTAKE-ADMITTED, BRANCH-INTAKE-BYTE-CEILING-EXCEEDED, BRANCH-INTAKE-JSON-SYNTAX-INVALID, BRANCH-INTAKE-DUPLICATE-JSON-KEY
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
