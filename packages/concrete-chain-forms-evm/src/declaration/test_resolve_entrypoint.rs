//! Unit tests for the four-slot `resolve_evm_chain_forms_declaration` entrypoint and its `telemetry-capture` span and event assertions (`CR-09`, `LC-13`, `BS33`, `S32`, `X33`).

use std::error::Error;

use chain_forms_port::declaration::{
    ChainFormsDeclarationError, ChainFormsIdentifier, ChainFormsInnerSelections,
    ChainFormsPlanParamsOverrides, ChainWordLayout, EVM_CHAIN_FORMS_DECLARATION,
    build_chain_forms_plan_params,
};
use protocol_products::intent_and_voucher_forms::Caip2ChainNamespace;
use telemetry_capture::capture::{
    ArmCaptureParamsOverrides, CapturedTelemetry, RecordedSpanId, arm, build_arm_capture_params,
};

use crate::declaration::{
    EvmChainFormsDeclarationDepsOverrides, EvmChainFormsDeclarationError,
    EvmChainFormsDeclarationOverrides, EvmChainFormsDeclarationParamsOverrides,
    EvmChainFormsDeclarationPayloadOverrides, EvmChainFormsDeclarationRefusalKind,
    EvmStagePlanCheck, ResolveEvmChainFormsDeclarationFn, build_evm_chain_forms_declaration,
    build_evm_chain_forms_declaration_deps, build_evm_chain_forms_declaration_params,
    build_evm_chain_forms_declaration_payload, resolve_evm_chain_forms_declaration,
};

const DECLARATION_TELEMETRY_TARGET: &str = "concrete_chain_forms_evm::declaration";

fn assert_resolve_span_captured(
    case_label: &str,
    captured: &CapturedTelemetry,
    expected_routed_member: &str,
) -> RecordedSpanId {
    assert_eq!(
        captured.spans.len(),
        1,
        "case `{case_label}` expected exactly one captured span",
    );
    let span = &captured.spans[0];
    assert_eq!(
        span.target, DECLARATION_TELEMETRY_TARGET,
        "case `{case_label}` span target",
    );
    assert_eq!(
        span.name, "resolve_evm_chain_forms_declaration",
        "case `{case_label}` span name",
    );
    assert_eq!(
        span.level,
        tracing::Level::DEBUG,
        "case `{case_label}` span level",
    );
    assert_eq!(
        span.field("expected_member"),
        Some(ChainFormsIdentifier::Evm.name()),
        "case `{case_label}` span expected_member",
    );
    assert_eq!(
        span.field("routed_member"),
        Some(expected_routed_member),
        "case `{case_label}` span routed_member",
    );
    assert_eq!(
        span.parent_span_id, None,
        "case `{case_label}` span parent_span_id",
    );
    assert_eq!(span.enter_count, 1, "case `{case_label}` span enter_count");
    assert_eq!(span.exit_count, 1, "case `{case_label}` span exit_count");
    span.id
}

/// Covers: CR-09, LC-13, BRANCH-RESOLVE-DECLARATION-REFUSE-NON-EVM-MEMBER
/// Contract: resolve_evm_chain_forms_declaration refuses non-Evm expected_member ahead of inspecting stage_plan_check and emits a secret-free span and WARN event naming evm, pq, and member_mismatch.
/// Arrange: fieldless deps, params with expected_member = Pq and a StagePlan(Pq), valid settings payload, and armed telemetry capture targeting concrete_chain_forms_evm::declaration.
/// Act: call resolve_evm_chain_forms_declaration via ResolveEvmChainFormsDeclarationFn and finish the capture guard.
/// Assert: returns Err(NonEvmMemberRequested { actual: Pq }), span captures routed_member = pq, and WARN event links to the span with expected_member = evm, actual_member = pq, and refusal_kind = member_mismatch.
#[test]
fn resolve_declaration_refuses_non_evm_member_and_emits_telemetry() {
    // Arrange
    let entrypoint: ResolveEvmChainFormsDeclarationFn = resolve_evm_chain_forms_declaration;
    let deps =
        build_evm_chain_forms_declaration_deps(EvmChainFormsDeclarationDepsOverrides::default());
    let pq_plan = build_chain_forms_plan_params(ChainFormsPlanParamsOverrides {
        expected_chain_forms: Some(ChainFormsIdentifier::Pq),
        ..Default::default()
    });
    let params =
        build_evm_chain_forms_declaration_params(EvmChainFormsDeclarationParamsOverrides {
            expected_member: Some(ChainFormsIdentifier::Pq),
            stage_plan_check: Some(EvmStagePlanCheck::StagePlan(pq_plan)),
        });
    let payload = build_evm_chain_forms_declaration_payload(
        EvmChainFormsDeclarationPayloadOverrides::default(),
    );
    let capture_guard = arm(build_arm_capture_params(ArmCaptureParamsOverrides {
        targets: Some(vec![DECLARATION_TELEMETRY_TARGET.to_owned()]),
        max_records: Some(8),
    }));

    // Act
    let result = entrypoint(&deps, params, payload);
    let captured = capture_guard.finish();

    // Assert
    assert_eq!(
        result,
        Err(EvmChainFormsDeclarationError::NonEvmMemberRequested {
            actual: ChainFormsIdentifier::Pq,
        }),
    );
    let span_id = assert_resolve_span_captured(
        "refuse_non_evm_member",
        &captured,
        ChainFormsIdentifier::Pq.name(),
    );
    assert_eq!(captured.events.len(), 1);
    let event = &captured.events[0];
    assert_eq!(event.target, DECLARATION_TELEMETRY_TARGET);
    assert_eq!(event.level, tracing::Level::WARN);
    assert_eq!(event.parent_span_id, Some(span_id));
    assert_eq!(
        event.field("expected_member"),
        Some(ChainFormsIdentifier::Evm.name()),
    );
    assert_eq!(
        event.field("actual_member"),
        Some(ChainFormsIdentifier::Pq.name()),
    );
    assert_eq!(
        event.field("refusal_kind"),
        Some(EvmChainFormsDeclarationRefusalKind::MemberMismatch.name()),
    );
} // resolve_declaration_refuses_non_evm_member_and_emits_telemetry

/// Covers: CR-09, LC-13, BS33, BRANCH-RESOLVE-DECLARATION-REFUSE-NON-EVM-PLAN-PARAMS
/// Contract: resolve_evm_chain_forms_declaration refuses StagePlan carrying Pq plan parameters when expected_member == Evm and emits a secret-free span and WARN event naming evm, pq, and plan_params_member_mismatch.
/// Arrange: fieldless deps, params with expected_member = Evm and StagePlan(Pq), valid settings payload, and armed telemetry capture.
/// Act: call resolve_evm_chain_forms_declaration and finish the capture guard.
/// Assert: returns Err(NonEvmPlanParams { actual: Pq }), span captures routed_member = evm, and WARN event links to the span with expected_member = evm, actual_member = pq, and refusal_kind = plan_params_member_mismatch.
#[test]
fn resolve_declaration_refuses_non_evm_plan_params_and_emits_telemetry() {
    // Arrange
    let deps =
        build_evm_chain_forms_declaration_deps(EvmChainFormsDeclarationDepsOverrides::default());
    let pq_plan = build_chain_forms_plan_params(ChainFormsPlanParamsOverrides {
        expected_chain_forms: Some(ChainFormsIdentifier::Pq),
        ..Default::default()
    });
    let params =
        build_evm_chain_forms_declaration_params(EvmChainFormsDeclarationParamsOverrides {
            expected_member: Some(ChainFormsIdentifier::Evm),
            stage_plan_check: Some(EvmStagePlanCheck::StagePlan(pq_plan)),
        });
    let payload = build_evm_chain_forms_declaration_payload(
        EvmChainFormsDeclarationPayloadOverrides::default(),
    );
    let capture_guard = arm(build_arm_capture_params(ArmCaptureParamsOverrides {
        targets: Some(vec![DECLARATION_TELEMETRY_TARGET.to_owned()]),
        max_records: Some(8),
    }));

    // Act
    let result = resolve_evm_chain_forms_declaration(&deps, params, payload);
    let captured = capture_guard.finish();

    // Assert
    assert_eq!(
        result,
        Err(EvmChainFormsDeclarationError::NonEvmPlanParams {
            actual: ChainFormsIdentifier::Pq,
        }),
    );
    let span_id = assert_resolve_span_captured(
        "refuse_non_evm_plan_params",
        &captured,
        ChainFormsIdentifier::Evm.name(),
    );
    assert_eq!(captured.events.len(), 1);
    let event = &captured.events[0];
    assert_eq!(event.target, DECLARATION_TELEMETRY_TARGET);
    assert_eq!(event.level, tracing::Level::WARN);
    assert_eq!(event.parent_span_id, Some(span_id));
    assert_eq!(
        event.field("expected_member"),
        Some(ChainFormsIdentifier::Evm.name()),
    );
    assert_eq!(
        event.field("actual_member"),
        Some(ChainFormsIdentifier::Pq.name()),
    );
    assert_eq!(
        event.field("refusal_kind"),
        Some(EvmChainFormsDeclarationRefusalKind::PlanParamsMemberMismatch.name()),
    );
} // resolve_declaration_refuses_non_evm_plan_params_and_emits_telemetry

/// Covers: CR-09, LC-13, BS33, BRANCH-RESOLVE-DECLARATION-REFUSE-INCONSISTENT-PLAN-PARAMS
/// Contract: resolve_evm_chain_forms_declaration refuses internally inconsistent Evm ChainFormsPlanParams by preserving ChainFormsDeclarationError inside PortDeclaration and emits a secret-free span and WARN event naming evm and port_declaration_failure.
/// Arrange: fieldless deps, Evm StagePlan with contradictory PqWords512 layout, valid settings payload, and armed telemetry capture.
/// Act: call resolve_evm_chain_forms_declaration and finish the capture guard.
/// Assert: returns Err(PortDeclaration(InconsistentPlanParams { identifier: Evm })) whose Error::source() downcasts to that exact ChainFormsDeclarationError, and WARN event links to the span with expected_member = evm and refusal_kind = port_declaration_failure.
#[test]
fn resolve_declaration_refuses_inconsistent_evm_plan_params_and_emits_telemetry() {
    // Arrange
    let deps =
        build_evm_chain_forms_declaration_deps(EvmChainFormsDeclarationDepsOverrides::default());
    let inconsistent_evm_plan = build_chain_forms_plan_params(ChainFormsPlanParamsOverrides {
        expected_chain_forms: Some(ChainFormsIdentifier::Evm),
        expected_word_layout: Some(ChainWordLayout::PqWords512),
        ..Default::default()
    });
    let params =
        build_evm_chain_forms_declaration_params(EvmChainFormsDeclarationParamsOverrides {
            expected_member: Some(ChainFormsIdentifier::Evm),
            stage_plan_check: Some(EvmStagePlanCheck::StagePlan(inconsistent_evm_plan)),
        });
    let payload = build_evm_chain_forms_declaration_payload(
        EvmChainFormsDeclarationPayloadOverrides::default(),
    );
    let capture_guard = arm(build_arm_capture_params(ArmCaptureParamsOverrides {
        targets: Some(vec![DECLARATION_TELEMETRY_TARGET.to_owned()]),
        max_records: Some(8),
    }));

    // Act
    let result = resolve_evm_chain_forms_declaration(&deps, params, payload);
    let captured = capture_guard.finish();

    // Assert
    let expected_inner = ChainFormsDeclarationError::InconsistentPlanParams {
        identifier: ChainFormsIdentifier::Evm,
    };
    assert_eq!(
        result,
        Err(EvmChainFormsDeclarationError::PortDeclaration(
            expected_inner.clone(),
        )),
    );
    if let Err(ref error) = result {
        assert_eq!(
            error
                .source()
                .and_then(|source| source.downcast_ref::<ChainFormsDeclarationError>()),
            Some(&expected_inner),
        );
    }
    let span_id = assert_resolve_span_captured(
        "refuse_inconsistent_evm_plan",
        &captured,
        ChainFormsIdentifier::Evm.name(),
    );
    assert_eq!(captured.events.len(), 1);
    let event = &captured.events[0];
    assert_eq!(event.target, DECLARATION_TELEMETRY_TARGET);
    assert_eq!(event.level, tracing::Level::WARN);
    assert_eq!(event.parent_span_id, Some(span_id));
    assert_eq!(
        event.field("expected_member"),
        Some(ChainFormsIdentifier::Evm.name()),
    );
    assert_eq!(
        event.field("refusal_kind"),
        Some(EvmChainFormsDeclarationRefusalKind::PortDeclarationFailure.name()),
    );
} // resolve_declaration_refuses_inconsistent_evm_plan_params_and_emits_telemetry

/// Covers: CR-09, LC-13, BS33, S32, X33, BRANCH-RESOLVE-DECLARATION-ACCEPT-GRAPH-DISCOVERY, BRANCH-RESOLVE-DECLARATION-ACCEPT-STAGE-PLAN
/// Contract: resolve_evm_chain_forms_declaration admits Evm requests for both GraphDiscoveryOnly and validated Evm StagePlan, returning the static Stage-1 Base EVM declaration and emitting a secret-free span and DEBUG admission event naming evm, evm_words_256, and eip155.
/// Arrange: fieldless deps, valid settings payload, one GraphDiscoveryOnly params, and one validated Evm StagePlan params.
/// Act: invoke resolve_evm_chain_forms_declaration on each mode inside its armed telemetry capture and collect both outcomes and captured telemetry snapshots.
/// Assert: both return Ok(expected_declaration) matching EVM_CHAIN_FORMS_DECLARATION with ChainFormsInnerSelections::None, and each emits one span and one DEBUG admission event naming member = evm, word_layout = evm_words_256, and caip2_namespace = eip155.
#[test]
fn resolve_declaration_accepts_graph_discovery_and_stage_plan_with_telemetry() {
    // Arrange
    let deps =
        build_evm_chain_forms_declaration_deps(EvmChainFormsDeclarationDepsOverrides::default());
    let payload = build_evm_chain_forms_declaration_payload(
        EvmChainFormsDeclarationPayloadOverrides::default(),
    );
    let expected = build_evm_chain_forms_declaration(EvmChainFormsDeclarationOverrides {
        settings: Some(payload.settings),
    });
    let valid_evm_plan = build_chain_forms_plan_params(ChainFormsPlanParamsOverrides {
        expected_chain_forms: Some(ChainFormsIdentifier::Evm),
        ..Default::default()
    });
    let cases = [
        (
            "graph_discovery_only",
            "BRANCH-RESOLVE-DECLARATION-ACCEPT-GRAPH-DISCOVERY",
            build_evm_chain_forms_declaration_params(EvmChainFormsDeclarationParamsOverrides {
                expected_member: Some(ChainFormsIdentifier::Evm),
                stage_plan_check: Some(EvmStagePlanCheck::GraphDiscoveryOnly),
            }),
            Ok(expected),
        ),
        (
            "stage_plan",
            "BRANCH-RESOLVE-DECLARATION-ACCEPT-STAGE-PLAN",
            build_evm_chain_forms_declaration_params(EvmChainFormsDeclarationParamsOverrides {
                expected_member: Some(ChainFormsIdentifier::Evm),
                stage_plan_check: Some(EvmStagePlanCheck::StagePlan(valid_evm_plan)),
            }),
            Ok(expected),
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(|(case_label, branch_tag, params, expected_outcome)| {
            let capture_guard = arm(build_arm_capture_params(ArmCaptureParamsOverrides {
                targets: Some(vec![DECLARATION_TELEMETRY_TARGET.to_owned()]),
                max_records: Some(8),
            }));
            let outcome = resolve_evm_chain_forms_declaration(&deps, params, payload);
            let captured = capture_guard.finish();
            (case_label, branch_tag, expected_outcome, outcome, captured)
        })
        .collect();

    // Assert
    for (case_label, branch_tag, expected_outcome, result, captured) in results {
        assert_eq!(
            result, expected_outcome,
            "case `{case_label}` ({branch_tag}) result",
        );
        if let Ok(declaration) = result {
            assert_eq!(
                declaration.port_declaration(),
                EVM_CHAIN_FORMS_DECLARATION,
                "case `{case_label}` ({branch_tag}) port_declaration",
            );
            assert_eq!(
                declaration.inner_selections(),
                ChainFormsInnerSelections::None,
                "case `{case_label}` ({branch_tag}) inner_selections",
            );
        }
        let span_id =
            assert_resolve_span_captured(case_label, &captured, ChainFormsIdentifier::Evm.name());
        assert_eq!(
            captured.events.len(),
            1,
            "case `{case_label}` ({branch_tag}) event count",
        );
        let event = &captured.events[0];
        assert_eq!(
            event.target, DECLARATION_TELEMETRY_TARGET,
            "case `{case_label}` ({branch_tag}) event target",
        );
        assert_eq!(
            event.level,
            tracing::Level::DEBUG,
            "case `{case_label}` ({branch_tag}) event level",
        );
        assert_eq!(
            event.parent_span_id,
            Some(span_id),
            "case `{case_label}` ({branch_tag}) event parent_span_id",
        );
        assert_eq!(
            event.field("member"),
            Some(ChainFormsIdentifier::Evm.name()),
            "case `{case_label}` ({branch_tag}) member field",
        );
        assert_eq!(
            event.field("word_layout"),
            Some(ChainWordLayout::EvmWords256.name()),
            "case `{case_label}` ({branch_tag}) word_layout field",
        );
        assert_eq!(
            event.field("caip2_namespace"),
            Some(Caip2ChainNamespace::Eip155.name()),
            "case `{case_label}` ({branch_tag}) caip2_namespace field",
        );
    }
} // resolve_declaration_accepts_graph_discovery_and_stage_plan_with_telemetry
