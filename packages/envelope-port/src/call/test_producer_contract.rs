//! Unit and contract-runner tests for [`run_envelope_producer_contract`] precondition and declared-bound fixture coverage refusals.

use boundary_wrappers::secret_wrapper::SecretMaterialKind;

use crate::declaration::{
    EnvelopeIdentifier, EnvelopeInputSlot, EnvelopeMemberDeclarationConstructorParamsOverrides,
    build_envelope_member_declaration,
};

use super::mock_contract_builders::build_complete_accepted_stage_fixtures_for_declaration;
use super::test_support_port::{TestConcreteEnvelopePort, TestPortFaultMode};
use super::{
    EnvelopeAcceptedStageFixtureOverrides, EnvelopeProducerContractCheck,
    EnvelopeProducerContractDepsOverrides, EnvelopeProducerContractError,
    EnvelopeProducerContractParamsOverrides, EnvelopeProducerContractPayloadOverrides,
    MAX_GENERATED_CONTRACT_CASES_PER_CHECK, build_envelope_accepted_stage_fixture,
    build_envelope_producer_contract_deps, build_envelope_producer_contract_params,
    build_envelope_producer_contract_payload, build_envelope_unaccepted_call_case,
    run_envelope_producer_contract,
};

/// Covers: CR-04@v3, IW-05@v3, BRANCH-PRODUCER-CONTRACT-PRECONDITION-OR-COVERAGE-REFUSAL
/// Contract: run_envelope_producer_contract validates member registration, generated_cases_per_plan in 1..=MAX_GENERATED_CONTRACT_CASES_PER_CHECK, accept_envelope admission on persisted regressions and fixtures, complete accepted stage-plan coverage, and exact declared byte-length bounds (32/64 B seeds and 16/262_128 B pairwise secrets) ahead of seeded proptest execution.
/// Arrange: unregistered member deps, 0 and MAX+1 case counts, unaccepted fixture payload, truncated plan-coverage payload, missing 64 B EntropyDraw seed payload, and pairwise MlKem1024 payload omitting the 262_128 B pairwise secret bound.
/// Act: invoke run_envelope_producer_contract on each invalid precondition or incomplete fixture payload.
/// Assert: each invocation returns the exact whole UnregisteredDeclarationMember, GeneratedCasesCountOutOfBounds, FixtureRejectedByAcceptance, MissingRequiredAcceptedPlan, or MissingDeclaredBoundFixture error.
#[test]
fn run_envelope_producer_contract_refuses_invalid_preconditions_and_incomplete_fixture_coverage() {
    // Arrange
    let empty_deps =
        build_envelope_producer_contract_deps(EnvelopeProducerContractDepsOverrides::default());
    let cat5_deps = build_envelope_producer_contract_deps(EnvelopeProducerContractDepsOverrides {
        call_deps: Some(TestConcreteEnvelopePort::build_deps_for(
            EnvelopeIdentifier::MlweCat5,
            TestPortFaultMode::Compliant,
        )),
        acceptance_deps: None,
    });
    let default_params =
        build_envelope_producer_contract_params(EnvelopeProducerContractParamsOverrides::default());

    let unaccepted = build_envelope_unaccepted_call_case(Default::default());
    let expected_refusal = unaccepted.expected_composition_refusal;
    let bad_fixture =
        build_envelope_accepted_stage_fixture(EnvelopeAcceptedStageFixtureOverrides {
            plan_params: Some(unaccepted.plan_params),
            idempotency_key: Some(unaccepted.idempotency_key),
            input: Some(unaccepted.input),
        });

    let mut missing_plan_fixtures =
        build_complete_accepted_stage_fixtures_for_declaration(&default_params.declaration);
    let removed_plan = missing_plan_fixtures.remove(0).plan_params;
    missing_plan_fixtures.retain(|fixture| fixture.plan_params != removed_plan);

    let mut missing_seed_bound_fixtures =
        build_complete_accepted_stage_fixtures_for_declaration(&default_params.declaration);
    missing_seed_bound_fixtures.pop();

    let pairwise_decl =
        build_envelope_member_declaration(EnvelopeMemberDeclarationConstructorParamsOverrides {
            identifier: Some(EnvelopeIdentifier::MlKem1024),
            ..EnvelopeMemberDeclarationConstructorParamsOverrides::default()
        });
    let pairwise_deps =
        build_envelope_producer_contract_deps(EnvelopeProducerContractDepsOverrides {
            call_deps: Some(TestConcreteEnvelopePort::build_deps_for(
                EnvelopeIdentifier::MlKem1024,
                TestPortFaultMode::Compliant,
            )),
            acceptance_deps: None,
        });
    let mut missing_pw_bound_fixtures =
        build_complete_accepted_stage_fixtures_for_declaration(&pairwise_decl);
    missing_pw_bound_fixtures.pop();

    // Act
    let unreg_err = run_envelope_producer_contract(
        &empty_deps,
        default_params.clone(),
        build_envelope_producer_contract_payload(
            EnvelopeProducerContractPayloadOverrides::default(),
        ),
    );
    let zero_cases_err = run_envelope_producer_contract(
        &cat5_deps,
        build_envelope_producer_contract_params(EnvelopeProducerContractParamsOverrides {
            declaration: None,
            generated_cases_per_plan: Some(0),
        }),
        build_envelope_producer_contract_payload(
            EnvelopeProducerContractPayloadOverrides::default(),
        ),
    );
    let over_max_err = run_envelope_producer_contract(
        &cat5_deps,
        build_envelope_producer_contract_params(EnvelopeProducerContractParamsOverrides {
            declaration: None,
            generated_cases_per_plan: Some(MAX_GENERATED_CONTRACT_CASES_PER_CHECK + 1),
        }),
        build_envelope_producer_contract_payload(
            EnvelopeProducerContractPayloadOverrides::default(),
        ),
    );
    let rejected_fixture_err = run_envelope_producer_contract(
        &cat5_deps,
        default_params.clone(),
        build_envelope_producer_contract_payload(EnvelopeProducerContractPayloadOverrides {
            persisted_regressions: None,
            accepted_stage_fixtures: Some(vec![bad_fixture]),
        }),
    );
    let missing_plan_err = run_envelope_producer_contract(
        &cat5_deps,
        default_params.clone(),
        build_envelope_producer_contract_payload(EnvelopeProducerContractPayloadOverrides {
            persisted_regressions: None,
            accepted_stage_fixtures: Some(missing_plan_fixtures),
        }),
    );
    let missing_seed_err = run_envelope_producer_contract(
        &cat5_deps,
        default_params,
        build_envelope_producer_contract_payload(EnvelopeProducerContractPayloadOverrides {
            persisted_regressions: None,
            accepted_stage_fixtures: Some(missing_seed_bound_fixtures),
        }),
    );
    let missing_pw_err = run_envelope_producer_contract(
        &pairwise_deps,
        build_envelope_producer_contract_params(EnvelopeProducerContractParamsOverrides {
            declaration: Some(pairwise_decl),
            generated_cases_per_plan: Some(1),
        }),
        build_envelope_producer_contract_payload(EnvelopeProducerContractPayloadOverrides {
            persisted_regressions: None,
            accepted_stage_fixtures: Some(missing_pw_bound_fixtures),
        }),
    );

    // Assert
    assert_eq!(
        unreg_err,
        Err(
            EnvelopeProducerContractError::UnregisteredDeclarationMember {
                member: EnvelopeIdentifier::MlweCat5,
            }
        )
    );
    assert_eq!(
        zero_cases_err,
        Err(
            EnvelopeProducerContractError::GeneratedCasesCountOutOfBounds {
                requested_cases: 0,
                max_cases: MAX_GENERATED_CONTRACT_CASES_PER_CHECK,
            }
        )
    );
    assert_eq!(
        over_max_err,
        Err(
            EnvelopeProducerContractError::GeneratedCasesCountOutOfBounds {
                requested_cases: MAX_GENERATED_CONTRACT_CASES_PER_CHECK + 1,
                max_cases: MAX_GENERATED_CONTRACT_CASES_PER_CHECK,
            }
        )
    );
    assert_eq!(
        rejected_fixture_err,
        Err(EnvelopeProducerContractError::FixtureRejectedByAcceptance {
            check: EnvelopeProducerContractCheck::AcceptedFixtureCoverage,
            refusal: expected_refusal,
        })
    );
    assert_eq!(
        missing_plan_err,
        Err(EnvelopeProducerContractError::MissingRequiredAcceptedPlan {
            member: EnvelopeIdentifier::MlweCat5,
            missing_plan_params: removed_plan,
        })
    );
    assert_eq!(
        missing_seed_err,
        Err(EnvelopeProducerContractError::MissingDeclaredBoundFixture {
            member: EnvelopeIdentifier::MlweCat5,
            slot: EnvelopeInputSlot::KeyGenerationSeed,
            expected_byte_length: 64,
            material_kind: SecretMaterialKind::EntropyDraw,
        })
    );
    assert_eq!(
        missing_pw_err,
        Err(EnvelopeProducerContractError::MissingDeclaredBoundFixture {
            member: EnvelopeIdentifier::MlKem1024,
            slot: EnvelopeInputSlot::PairwiseSecretsPayload,
            expected_byte_length: 262_128,
            material_kind: SecretMaterialKind::RecipientEnvelopeSecret,
        })
    );
} // run_envelope_producer_contract_refuses_invalid_preconditions_and_incomplete_fixture_coverage
