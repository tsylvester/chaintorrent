//! Unit tests for `run_delivery_stage_producer_contract` covering empty/unregistered, port/plan parity, acceptance refusal, call failure, missing declared-form coverage, and full `Fresh` + `ResumeByKey` success (`CD-01` to `CD-06`, `CD-08`).

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;

use crate::acceptance::DeliveryStageCompositionRefusal;
use crate::declaration::{
    DeliveryStageFormDescriptor, DeliveryStageIdentifier, DeliveryStageOperationKind,
    build_mint_delivery_form, build_resale_transfer_form,
};
use crate::error::{
    DeliveryStageCapabilityIdentifier, DeliveryStageError, DeliveryStageRecoveryAction,
    PreEffectDeliveryDisposition, PreEffectMemberErrorParams,
};
use crate::port::{
    DeliveryStageFreshInput, DeliveryStageInvocationEnvelope, DeliveryStagePortParams,
    build_delivery_stage_port_payload, build_mint_delivery_input,
};

use super::interface::{
    DeliveryStageContractError, DeliveryStageContractSection, DeliveryStageProducerCase,
    DeliveryStageProducerContractFn, DeliveryStageProducerContractPayload,
};
use super::mock::{
    DeliveryStageProducerContractPayloadOverrides, build_delivery_stage_call_deps,
    build_delivery_stage_contract_deps, build_delivery_stage_producer_contract_params,
    build_delivery_stage_producer_contract_payload,
};
use super::run_delivery_stage_producer_contract;
use super::test::{
    SampleConcreteMemberError, ScriptedDeliveryStagePort, conformant_delivery_port, deps_with_port,
    poll_to_ready, recover_from_fresh,
};
use super::test_fixtures::{
    coherent_fresh_case, coherent_resume_case, full_member_declaration,
    unaccepted_evm_mint_plan_params,
};

/// Covers: CD-01@v3, CD-02@v3, CD-04@v3, CD-05@v3, CD-06@v3, CD-08@v3, BRANCH-PRODUCER-EMPTY-OR-UNREGISTERED
/// Contract: run_delivery_stage_producer_contract refuses empty cases with EmptySection(Accepted) and unregistered members with UnregisteredMember before calling call_delivery_stage.
/// Arrange: populated deps with empty cases, and empty deps with a non-empty producer payload.
/// Act: invoke run_delivery_stage_producer_contract on both inputs.
/// Assert: empty cases yields EmptySection { section: Accepted }; unregistered member yields UnregisteredMember { identifier: SettlementDelivery }.
#[test]
fn producer_contract_refuses_empty_cases_and_unregistered_member() {
    // Arrange
    let runner: DeliveryStageProducerContractFn = run_delivery_stage_producer_contract;
    let declaration = full_member_declaration(false);
    let populated_deps = deps_with_port(conformant_delivery_port());
    let empty_deps = build_delivery_stage_call_deps(Default::default());
    let populated_contract_deps =
        build_delivery_stage_contract_deps(&populated_deps, Default::default());
    let empty_contract_deps = build_delivery_stage_contract_deps(&empty_deps, Default::default());
    let params = build_delivery_stage_producer_contract_params(&declaration, Default::default());

    // Act
    let empty_err = poll_to_ready(runner(
        &populated_contract_deps,
        params,
        build_delivery_stage_producer_contract_payload(
            DeliveryStageProducerContractPayloadOverrides {
                cases: Some(vec![]),
            },
        ),
    ))
    .expect_err("empty producer suite must fail");
    let unreg_err = poll_to_ready(runner(
        &empty_contract_deps,
        params,
        build_delivery_stage_producer_contract_payload(Default::default()),
    ))
    .expect_err("unregistered member must fail");

    // Assert
    assert_eq!(
        empty_err,
        DeliveryStageContractError::EmptySection {
            section: DeliveryStageContractSection::Accepted,
        }
    );
    assert_eq!(
        unreg_err,
        DeliveryStageContractError::UnregisteredMember {
            identifier: DeliveryStageIdentifier::SettlementDelivery,
        }
    );
} // producer_contract_refuses_empty_cases_and_unregistered_member

/// Covers: CD-01@v3, CD-02@v3, CD-03@v3, BRANCH-PRODUCER-PORT-PLAN-MISMATCH
/// Contract: run_delivery_stage_producer_contract refuses port_params/plan_params mismatches and invalid ResumeByKey operation/scope configurations with PortPlanParamsMismatch(Accepted, case_index).
/// Arrange: (a) Fresh Mint case with mismatched enforces_delivery_only_ownership_guard on port_params, and (b) Terminal Mint ResumeByKey case carrying SagaFinalizer scope.
/// Act: invoke run_delivery_stage_producer_contract for both misconfigured suites.
/// Assert: both resolve to PortPlanParamsMismatch { section: Accepted, case_index: 0 }.
#[test]
fn producer_contract_refuses_port_plan_and_resume_scope_mismatches() {
    // Arrange
    let declaration = full_member_declaration(false);
    let call_deps = deps_with_port(conformant_delivery_port());
    let contract_deps = build_delivery_stage_contract_deps(&call_deps, Default::default());
    let params = build_delivery_stage_producer_contract_params(&declaration, Default::default());
    let mint_form = DeliveryStageFormDescriptor::Mint(build_mint_delivery_form(Default::default()));
    let mut bad_guard_case = coherent_fresh_case(&declaration, mint_form);
    bad_guard_case
        .port_params
        .enforces_delivery_only_ownership_guard = false;
    let bad_resume_case = coherent_resume_case(
        &declaration,
        mint_form,
        ExecutionIdempotencyScopeKind::SagaFinalizer,
    );

    // Act
    let err_a = poll_to_ready(run_delivery_stage_producer_contract(
        &contract_deps,
        params,
        DeliveryStageProducerContractPayload {
            cases: vec![bad_guard_case],
        },
    ))
    .expect_err("port/plan guard mismatch must fail");
    let err_b = poll_to_ready(run_delivery_stage_producer_contract(
        &contract_deps,
        params,
        DeliveryStageProducerContractPayload {
            cases: vec![bad_resume_case],
        },
    ))
    .expect_err("Terminal ResumeByKey with SagaFinalizer must fail");

    // Assert
    assert_eq!(
        err_a,
        DeliveryStageContractError::PortPlanParamsMismatch {
            section: DeliveryStageContractSection::Accepted,
            case_index: 0,
        }
    );
    assert_eq!(
        err_b,
        DeliveryStageContractError::PortPlanParamsMismatch {
            section: DeliveryStageContractSection::Accepted,
            case_index: 0,
        }
    );
} // producer_contract_refuses_port_plan_and_resume_scope_mismatches

/// Covers: CD-01@v3, CD-08@v3, BRANCH-PRODUCER-ACCEPTANCE-REFUSED
/// Contract: run_delivery_stage_producer_contract validates every Fresh case through admit_delivery_stage_composition ahead of call_delivery_stage and returns ProducerAcceptanceRefused on refusal.
/// Arrange: a port that panics if invoked and a Fresh case carrying an unaccepted Evm Mint form (aligned with port_params and declared Mint finality).
/// Act: invoke run_delivery_stage_producer_contract.
/// Assert: returns ProducerAcceptanceRefused { case_index: 0, .. } without calling the port.
#[test]
fn producer_contract_refuses_fresh_case_failing_acceptance() {
    // Arrange
    let declaration = full_member_declaration(false);
    let call_deps = deps_with_port(ScriptedDeliveryStagePort::new(|_, _| {
        panic!("port must not run after acceptance refusal")
    }));
    let contract_deps = build_delivery_stage_contract_deps(&call_deps, Default::default());
    let params = build_delivery_stage_producer_contract_params(&declaration, Default::default());
    let bad_plan = unaccepted_evm_mint_plan_params();
    let expected_bad_form = bad_plan.selected_form;
    let mint_finality = declaration
        .finality_for_operation(DeliveryStageOperationKind::Mint)
        .expect("mint finality");
    let case = DeliveryStageProducerCase {
        port_params: DeliveryStagePortParams {
            selected_form: bad_plan.selected_form,
            release_form: bad_plan.release_form,
            compatibility_statement_form: bad_plan.compatibility_statement_form,
            expected_verifier_form: bad_plan.expected_verifier_form,
            finality: mint_finality,
            enforces_delivery_only_ownership_guard: bad_plan
                .finality_ordering
                .enforces_delivery_only_ownership_guard,
        },
        plan_params: bad_plan,
        payload: build_delivery_stage_port_payload(Default::default()),
    };

    // Act
    let err = poll_to_ready(run_delivery_stage_producer_contract(
        &contract_deps,
        params,
        DeliveryStageProducerContractPayload { cases: vec![case] },
    ))
    .expect_err("unaccepted form must fail at acceptance");

    // Assert
    assert_eq!(
        err,
        DeliveryStageContractError::ProducerAcceptanceRefused {
            case_index: 0,
            refusal: Box::new(DeliveryStageCompositionRefusal::UnacceptedDeliveryForm {
                member_id: DeliveryStageIdentifier::SettlementDelivery,
                form: expected_bad_form,
            }),
        }
    );
} // producer_contract_refuses_fresh_case_failing_acceptance

/// Covers: CD-01@v3, CD-03@v3, BRANCH-PRODUCER-CALL-FAILED
/// Contract: run_delivery_stage_producer_contract wraps call_delivery_stage Err(error) into ProducerCallFailed preserving disposition, opaque member source downcasting, and moved single-use recovery.
/// Arrange: a scripted port returning PreEffectFailure with SampleConcreteMemberError and recovered single-use inputs.
/// Act: invoke run_delivery_stage_producer_contract on an admitted Fresh Mint case.
/// Assert: returns ProducerCallFailed { case_index: 0, error } where error equals the whole expected DeliveryStageError, downcasts to SampleConcreteMemberError, and recovers all four single-use inputs identically.
#[test]
fn producer_contract_preserves_call_failure_source_and_recovery() {
    // Arrange
    let declaration = full_member_declaration(false);
    let call_deps = deps_with_port(ScriptedDeliveryStagePort::new(|_, payload| {
        let unconsumed_inputs = match payload.envelope {
            DeliveryStageInvocationEnvelope::Fresh(fresh) => recover_from_fresh(fresh),
            DeliveryStageInvocationEnvelope::ResumeByKey(_) => None,
        };
        Err(DeliveryStageError::from_pre_effect_member_source(
            PreEffectMemberErrorParams {
                disposition: PreEffectDeliveryDisposition::PreEffectFailure,
                operation_kind: DeliveryStageOperationKind::Mint,
                failed_capability: DeliveryStageCapabilityIdentifier::DeliveryProof,
                recovery_action: DeliveryStageRecoveryAction::VerifyRecipientKeysAndStatement,
                source: Box::new(SampleConcreteMemberError {
                    detail: String::from("producer-call-failed-source"),
                }),
                unconsumed_inputs,
            },
        ))
    }));
    let contract_deps = build_delivery_stage_contract_deps(&call_deps, Default::default());
    let params = build_delivery_stage_producer_contract_params(&declaration, Default::default());
    let mint_form = DeliveryStageFormDescriptor::Mint(build_mint_delivery_form(Default::default()));
    let expected_error =
        DeliveryStageError::from_pre_effect_member_source(PreEffectMemberErrorParams {
            disposition: PreEffectDeliveryDisposition::PreEffectFailure,
            operation_kind: DeliveryStageOperationKind::Mint,
            failed_capability: DeliveryStageCapabilityIdentifier::DeliveryProof,
            recovery_action: DeliveryStageRecoveryAction::VerifyRecipientKeysAndStatement,
            source: Box::new(SampleConcreteMemberError {
                detail: String::from("producer-call-failed-source"),
            }),
            unconsumed_inputs: recover_from_fresh(DeliveryStageFreshInput::Mint(Box::new(
                build_mint_delivery_input(Default::default()),
            ))),
        });

    // Act
    let err = poll_to_ready(run_delivery_stage_producer_contract(
        &contract_deps,
        params,
        DeliveryStageProducerContractPayload {
            cases: vec![coherent_fresh_case(&declaration, mint_form)],
        },
    ))
    .expect_err("member call error must surface");

    // Assert
    let DeliveryStageContractError::ProducerCallFailed { case_index, error } = err else {
        panic!("expected ProducerCallFailed, got {err:?}");
    };
    assert_eq!(case_index, 0);
    assert_eq!(*error, expected_error);
    assert_eq!(
        error.downcast_member_source::<SampleConcreteMemberError>(),
        Some(&SampleConcreteMemberError {
            detail: String::from("producer-call-failed-source"),
        })
    );
    assert_eq!(
        error.into_unconsumed_inputs(),
        expected_error.into_unconsumed_inputs()
    );
} // producer_contract_preserves_call_failure_source_and_recovery

/// Covers: CD-01@v3, CD-02@v3, CD-04@v3, CD-05@v3, CD-06@v3, CD-08@v3, BRANCH-PRODUCER-MISSING-FORM-COVERAGE
/// Contract: run_delivery_stage_producer_contract refuses partial or resume-only suites with MissingDeclaredFormCoverage naming the first uncovered declared form in ascending order.
/// Arrange: full member declaration with only a single Mint Fresh case submitted.
/// Act: invoke run_delivery_stage_producer_contract.
/// Assert: resolves to MissingDeclaredFormCoverage naming the first uncovered declared form after Mint.
#[test]
fn producer_contract_refuses_missing_declared_form_coverage() {
    // Arrange
    let declaration = full_member_declaration(false);
    let call_deps = deps_with_port(conformant_delivery_port());
    let contract_deps = build_delivery_stage_contract_deps(&call_deps, Default::default());
    let params = build_delivery_stage_producer_contract_params(&declaration, Default::default());
    let mint_form = DeliveryStageFormDescriptor::Mint(build_mint_delivery_form(Default::default()));
    let expected_first_missing = declaration
        .accepted_forms()
        .iter()
        .copied()
        .find(|f| *f != mint_form)
        .expect("at least one other declared form");

    // Act
    let err = poll_to_ready(run_delivery_stage_producer_contract(
        &contract_deps,
        params,
        DeliveryStageProducerContractPayload {
            cases: vec![coherent_fresh_case(&declaration, mint_form)],
        },
    ))
    .expect_err("incomplete form coverage must fail");

    // Assert
    assert_eq!(
        err,
        DeliveryStageContractError::MissingDeclaredFormCoverage {
            missing_form: expected_first_missing,
        }
    );
} // producer_contract_refuses_missing_declared_form_coverage

/// Covers: CD-01@v3, CD-02@v3, CD-03@v3, CD-04@v3, CD-05@v3, CD-06@v3, CD-08@v3, BRANCH-PRODUCER-SUCCESS
/// Contract: run_delivery_stage_producer_contract passes when every declared form is covered by an admitted Fresh case plus primary ResumeByKey, SagaFinalizer, and SagaCompensation cases, returning exact counts and ordered sets.
/// Arrange: full member declaration (8 declared forms across all 5 operations and 4 claim-lineage modes, with Compensable ResaleTransfer), all 8 Fresh cases plus 3 ResumeByKey cases (primary Mint resume, Resale SagaFinalizer, Resale SagaCompensation).
/// Act: invoke run_delivery_stage_producer_contract.
/// Assert: resolves to Ok with cases_verified == 11, fresh_cases_verified == 8, resume_cases_verified == 3, verified_forms == declaration.accepted_forms(), and verified_operations covering all 5 DeliveryStageOperationKind variants.
#[test]
fn producer_contract_passes_full_fresh_and_resume_suite() {
    // Arrange
    let declaration = full_member_declaration(true);
    let call_deps = deps_with_port(conformant_delivery_port());
    let contract_deps = build_delivery_stage_contract_deps(&call_deps, Default::default());
    let params = build_delivery_stage_producer_contract_params(&declaration, Default::default());
    let mut cases: Vec<_> = declaration
        .accepted_forms()
        .iter()
        .copied()
        .map(|form| coherent_fresh_case(&declaration, form))
        .collect();
    let mint_form = DeliveryStageFormDescriptor::Mint(build_mint_delivery_form(Default::default()));
    let resale_form =
        DeliveryStageFormDescriptor::ResaleTransfer(build_resale_transfer_form(Default::default()));
    cases.push(coherent_resume_case(
        &declaration,
        mint_form,
        ExecutionIdempotencyScopeKind::StageExecution,
    ));
    cases.push(coherent_resume_case(
        &declaration,
        resale_form,
        ExecutionIdempotencyScopeKind::SagaFinalizer,
    ));
    cases.push(coherent_resume_case(
        &declaration,
        resale_form,
        ExecutionIdempotencyScopeKind::SagaCompensation,
    ));

    // Act
    let summary = poll_to_ready(run_delivery_stage_producer_contract(
        &contract_deps,
        params,
        DeliveryStageProducerContractPayload { cases },
    ))
    .expect("complete conformant producer suite must succeed");

    // Assert
    assert_eq!(summary.cases_verified, 11);
    assert_eq!(summary.fresh_cases_verified, 8);
    assert_eq!(summary.resume_cases_verified, 3);
    assert_eq!(summary.verified_forms, *declaration.accepted_forms());
    assert_eq!(
        summary.verified_operations,
        BTreeSet::from(DeliveryStageOperationKind::ALL)
    );
} // producer_contract_passes_full_fresh_and_resume_suite
