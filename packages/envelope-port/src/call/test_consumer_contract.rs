//! Unit and contract-runner tests for [`run_envelope_consumer_contract`] precondition and declared-bound fixture coverage refusals.

use boundary_wrappers::secret_wrapper::SecretMaterialKind;

use crate::declaration::{
    EnvelopeIdentifier, EnvelopeInputSlot, EnvelopeMemberDeclarationConstructorParamsOverrides,
    build_envelope_member_declaration,
};

use super::mock_contract_builders::build_complete_accepted_stage_fixtures_for_declaration;
use super::test_support_port::{TestConcreteEnvelopePort, TestPortFaultMode};
use super::{
    EnvelopeAcceptedStageFixtureOverrides, EnvelopeConsumerContractCheck,
    EnvelopeConsumerContractDepsOverrides, EnvelopeConsumerContractError,
    EnvelopeConsumerContractParamsOverrides, EnvelopeConsumerContractPayloadOverrides,
    MAX_GENERATED_CONTRACT_CASES_PER_CHECK, build_envelope_accepted_stage_fixture,
    build_envelope_consumer_contract_deps, build_envelope_consumer_contract_params,
    build_envelope_consumer_contract_payload, build_envelope_unaccepted_call_case,
    run_envelope_consumer_contract,
};

/// Covers: CR-04@v3, IW-05@v3, BRANCH-CONSUMER-CONTRACT-PRECONDITION-OR-COVERAGE-REFUSAL
/// Contract: run_envelope_consumer_contract validates member registration, generated_cases_per_slot in 1..=MAX_GENERATED_CONTRACT_CASES_PER_CHECK, accept_envelope admission on accepted fixtures and MalformedInput regressions, complete accepted stage-plan coverage, and exact declared byte-length bounds (32/64 B seeds and 16/262_128 B pairwise secrets) ahead of negative and malformed checks.
/// Arrange: unregistered deps, 0 and MAX+1 case counts, unaccepted positive fixture, missing required plan payload, missing 64 B seed payload, and pairwise MlKem1024 payload missing the 262_128 B pairwise secret bound.
/// Act: invoke run_envelope_consumer_contract across each invalid precondition or incomplete fixture payload.
/// Assert: each invocation returns the exact whole UnregisteredDeclarationMember, GeneratedCasesCountOutOfBounds, FixtureRejectedByAcceptance, MissingRequiredAcceptedPlan, or MissingDeclaredBoundFixture error.
#[test]
fn run_envelope_consumer_contract_refuses_invalid_preconditions_and_incomplete_fixture_coverage() {
    // Arrange
    let empty_deps =
        build_envelope_consumer_contract_deps(EnvelopeConsumerContractDepsOverrides::default());
    let cat5_deps = build_envelope_consumer_contract_deps(EnvelopeConsumerContractDepsOverrides {
        call_deps: Some(TestConcreteEnvelopePort::build_deps_for(
            EnvelopeIdentifier::MlweCat5,
            TestPortFaultMode::Compliant,
        )),
        acceptance_deps: None,
    });
    let default_params =
        build_envelope_consumer_contract_params(EnvelopeConsumerContractParamsOverrides::default());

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

    let mut missing_seed_fixtures =
        build_complete_accepted_stage_fixtures_for_declaration(&default_params.declaration);
    missing_seed_fixtures.pop();

    let pairwise_decl =
        build_envelope_member_declaration(EnvelopeMemberDeclarationConstructorParamsOverrides {
            identifier: Some(EnvelopeIdentifier::MlKem1024),
            ..EnvelopeMemberDeclarationConstructorParamsOverrides::default()
        });
    let pairwise_deps =
        build_envelope_consumer_contract_deps(EnvelopeConsumerContractDepsOverrides {
            call_deps: Some(TestConcreteEnvelopePort::build_deps_for(
                EnvelopeIdentifier::MlKem1024,
                TestPortFaultMode::Compliant,
            )),
            acceptance_deps: None,
        });
    let mut missing_pw_fixtures =
        build_complete_accepted_stage_fixtures_for_declaration(&pairwise_decl);
    missing_pw_fixtures.pop();

    // Act
    let unreg_err = run_envelope_consumer_contract(
        &empty_deps,
        default_params.clone(),
        build_envelope_consumer_contract_payload(
            EnvelopeConsumerContractPayloadOverrides::default(),
        ),
    );
    let zero_err = run_envelope_consumer_contract(
        &cat5_deps,
        build_envelope_consumer_contract_params(EnvelopeConsumerContractParamsOverrides {
            declaration: None,
            generated_cases_per_slot: Some(0),
        }),
        build_envelope_consumer_contract_payload(
            EnvelopeConsumerContractPayloadOverrides::default(),
        ),
    );
    let over_max_err = run_envelope_consumer_contract(
        &cat5_deps,
        build_envelope_consumer_contract_params(EnvelopeConsumerContractParamsOverrides {
            declaration: None,
            generated_cases_per_slot: Some(MAX_GENERATED_CONTRACT_CASES_PER_CHECK + 1),
        }),
        build_envelope_consumer_contract_payload(
            EnvelopeConsumerContractPayloadOverrides::default(),
        ),
    );
    let rejected_fixture_err = run_envelope_consumer_contract(
        &cat5_deps,
        default_params.clone(),
        build_envelope_consumer_contract_payload(EnvelopeConsumerContractPayloadOverrides {
            persisted_regressions: None,
            accepted_stage_fixtures: Some(vec![bad_fixture]),
        }),
    );
    let missing_plan_err = run_envelope_consumer_contract(
        &cat5_deps,
        default_params.clone(),
        build_envelope_consumer_contract_payload(EnvelopeConsumerContractPayloadOverrides {
            persisted_regressions: None,
            accepted_stage_fixtures: Some(missing_plan_fixtures),
        }),
    );
    let missing_seed_err = run_envelope_consumer_contract(
        &cat5_deps,
        default_params,
        build_envelope_consumer_contract_payload(EnvelopeConsumerContractPayloadOverrides {
            persisted_regressions: None,
            accepted_stage_fixtures: Some(missing_seed_fixtures),
        }),
    );
    let missing_pw_err = run_envelope_consumer_contract(
        &pairwise_deps,
        build_envelope_consumer_contract_params(EnvelopeConsumerContractParamsOverrides {
            declaration: Some(pairwise_decl),
            generated_cases_per_slot: Some(1),
        }),
        build_envelope_consumer_contract_payload(EnvelopeConsumerContractPayloadOverrides {
            persisted_regressions: None,
            accepted_stage_fixtures: Some(missing_pw_fixtures),
        }),
    );

    // Assert
    assert_eq!(
        unreg_err,
        Err(
            EnvelopeConsumerContractError::UnregisteredDeclarationMember {
                member: EnvelopeIdentifier::MlweCat5,
            }
        )
    );
    assert_eq!(
        zero_err,
        Err(
            EnvelopeConsumerContractError::GeneratedCasesCountOutOfBounds {
                requested_cases: 0,
                max_cases: MAX_GENERATED_CONTRACT_CASES_PER_CHECK,
            }
        )
    );
    assert_eq!(
        over_max_err,
        Err(
            EnvelopeConsumerContractError::GeneratedCasesCountOutOfBounds {
                requested_cases: MAX_GENERATED_CONTRACT_CASES_PER_CHECK + 1,
                max_cases: MAX_GENERATED_CONTRACT_CASES_PER_CHECK,
            }
        )
    );
    assert_eq!(
        rejected_fixture_err,
        Err(EnvelopeConsumerContractError::FixtureRejectedByAcceptance {
            check: EnvelopeConsumerContractCheck::AcceptedFormsAndBoundsSucceed,
            refusal: expected_refusal,
        })
    );
    assert_eq!(
        missing_plan_err,
        Err(EnvelopeConsumerContractError::MissingRequiredAcceptedPlan {
            member: EnvelopeIdentifier::MlweCat5,
            missing_plan_params: removed_plan,
        })
    );
    assert_eq!(
        missing_seed_err,
        Err(EnvelopeConsumerContractError::MissingDeclaredBoundFixture {
            member: EnvelopeIdentifier::MlweCat5,
            slot: EnvelopeInputSlot::KeyGenerationSeed,
            expected_byte_length: 64,
            material_kind: SecretMaterialKind::EntropyDraw,
        })
    );
    assert_eq!(
        missing_pw_err,
        Err(EnvelopeConsumerContractError::MissingDeclaredBoundFixture {
            member: EnvelopeIdentifier::MlKem1024,
            slot: EnvelopeInputSlot::PairwiseSecretsPayload,
            expected_byte_length: 262_128,
            material_kind: SecretMaterialKind::RecipientEnvelopeSecret,
        })
    );
} // run_envelope_consumer_contract_refuses_invalid_preconditions_and_incomplete_fixture_coverage
