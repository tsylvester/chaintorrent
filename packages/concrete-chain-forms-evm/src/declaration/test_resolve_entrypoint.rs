//! Unit tests for the four-slot `resolve_evm_chain_forms_declaration` entrypoint (`CR-09@v2`, `LC-13`, `BS33`, `S32`, `X33`).

use std::error::Error;

use chain_forms_port::declaration::{
    ChainFormsDeclarationError, ChainFormsIdentifier, ChainFormsInnerSelections,
    ChainFormsPlanParamsOverrides, ChainWordLayout, EVM_CHAIN_FORMS_DECLARATION,
    build_chain_forms_plan_params,
};

use crate::declaration::{
    EvmChainFormsDeclarationDepsOverrides, EvmChainFormsDeclarationError,
    EvmChainFormsDeclarationOverrides, EvmChainFormsDeclarationParamsOverrides,
    EvmChainFormsDeclarationPayloadOverrides, EvmStagePlanCheck, ResolveEvmChainFormsDeclarationFn,
    build_evm_chain_forms_declaration, build_evm_chain_forms_declaration_deps,
    build_evm_chain_forms_declaration_params, build_evm_chain_forms_declaration_payload,
    resolve_evm_chain_forms_declaration,
};

/// Covers: CR-09@v2, LC-13, BRANCH-RESOLVE-DECLARATION-REFUSE-NON-EVM-MEMBER@v2
/// Contract: resolve_evm_chain_forms_declaration refuses non-Evm expected_member ahead of inspecting stage_plan_check.
/// Arrange: fieldless deps, params with expected_member = Pq and a StagePlan(Pq), and valid settings payload.
/// Act: call resolve_evm_chain_forms_declaration via ResolveEvmChainFormsDeclarationFn.
/// Assert: returns Err(NonEvmMemberRequested { actual: Pq }).
#[test]
fn resolve_declaration_refuses_non_evm_member() {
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

    // Act
    let result = entrypoint(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(EvmChainFormsDeclarationError::NonEvmMemberRequested {
            actual: ChainFormsIdentifier::Pq,
        }),
    );
} // resolve_declaration_refuses_non_evm_member

/// Covers: CR-09@v2, LC-13, BS33, BRANCH-RESOLVE-DECLARATION-REFUSE-NON-EVM-PLAN-PARAMS@v2
/// Contract: resolve_evm_chain_forms_declaration refuses StagePlan carrying Pq plan parameters when expected_member == Evm.
/// Arrange: fieldless deps, params with expected_member = Evm and StagePlan(Pq), and valid settings payload.
/// Act: call resolve_evm_chain_forms_declaration.
/// Assert: returns Err(NonEvmPlanParams { actual: Pq }).
#[test]
fn resolve_declaration_refuses_non_evm_plan_params() {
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

    // Act
    let result = resolve_evm_chain_forms_declaration(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(EvmChainFormsDeclarationError::NonEvmPlanParams {
            actual: ChainFormsIdentifier::Pq,
        }),
    );
} // resolve_declaration_refuses_non_evm_plan_params

/// Covers: CR-09@v2, LC-13, BS33, BRANCH-RESOLVE-DECLARATION-REFUSE-INCONSISTENT-PLAN-PARAMS@v2
/// Contract: resolve_evm_chain_forms_declaration refuses internally inconsistent Evm ChainFormsPlanParams by preserving ChainFormsDeclarationError inside PortDeclaration.
/// Arrange: fieldless deps, Evm StagePlan with contradictory PqWords512 layout, and valid settings payload.
/// Act: call resolve_evm_chain_forms_declaration.
/// Assert: returns Err(PortDeclaration(InconsistentPlanParams { identifier: Evm })) whose Error::source() downcasts to that exact ChainFormsDeclarationError.
#[test]
fn resolve_declaration_refuses_inconsistent_evm_plan_params() {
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

    // Act
    let result = resolve_evm_chain_forms_declaration(&deps, params, payload);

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
} // resolve_declaration_refuses_inconsistent_evm_plan_params

/// Covers: CR-09@v2, LC-13, BS33, S32, X33, BRANCH-RESOLVE-DECLARATION-ACCEPT-GRAPH-DISCOVERY@v2, BRANCH-RESOLVE-DECLARATION-ACCEPT-STAGE-PLAN@v2
/// Contract: resolve_evm_chain_forms_declaration admits Evm requests for both GraphDiscoveryOnly and validated Evm StagePlan, returning the static Stage-1 Base EVM declaration.
/// Arrange: fieldless deps, valid settings payload, one GraphDiscoveryOnly params, and one validated Evm StagePlan params.
/// Act: invoke resolve_evm_chain_forms_declaration on each mode and collect both outcomes.
/// Assert: both return Ok(expected_declaration) matching EVM_CHAIN_FORMS_DECLARATION with ChainFormsInnerSelections::None.
#[test]
fn resolve_declaration_accepts_graph_discovery_and_stage_plan() {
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
            "BRANCH-RESOLVE-DECLARATION-ACCEPT-GRAPH-DISCOVERY@v2",
            build_evm_chain_forms_declaration_params(EvmChainFormsDeclarationParamsOverrides {
                expected_member: Some(ChainFormsIdentifier::Evm),
                stage_plan_check: Some(EvmStagePlanCheck::GraphDiscoveryOnly),
            }),
            Ok(expected),
        ),
        (
            "stage_plan",
            "BRANCH-RESOLVE-DECLARATION-ACCEPT-STAGE-PLAN@v2",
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
            let outcome = resolve_evm_chain_forms_declaration(&deps, params, payload);
            (case_label, branch_tag, expected_outcome, outcome)
        })
        .collect();

    // Assert
    for (case_label, branch_tag, expected_outcome, result) in results {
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
    }
} // resolve_declaration_accepts_graph_discovery_and_stage_plan
