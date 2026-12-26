//! Unit tests for `run_delivery_stage_consumer_contract` covering empty sections, accepted/bound-admitted failures, and complete four-section consumer success (`CD-01` to `CD-06`, `CD-08`).

use std::collections::BTreeSet;

use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, TestRunner};
use protocol_products::credential_forms::IdentityScope;
use protocol_products::delivery_statements::{
    DeliveryStatementFormDescriptor, DeliveryStatementReceiptParams,
    arb_malformed_delivery_statement_product,
};

use crate::acceptance::{DeliveryStageCompositionRefusal, build_delivery_stage_input_forms};
use crate::declaration::{
    DeliveryStageFormDescriptor, DeliveryStageIdentifier, DeliveryStageMemberDeclaration,
    DeliveryStageOperationKind, build_asset_scope_grant_form, build_mint_delivery_form,
};
use crate::error::{DeliveryStageError, LiveLeaseConflictErrorParams};
use crate::port::{
    DeliveryStageFreshInput, DeliveryStageInvocationEnvelope, DeliveryStageOutput,
    DeliveryStagePortPayloadOverrides, MintDeliveryInputOverrides,
    build_archive_envelope_pickup_output, build_delivery_stage_port_payload,
    build_mint_delivery_input,
};

use super::extract_delivery_stage_input_forms;
use super::interface::{
    DeliveryStageConsumerContractFn, DeliveryStageConsumerContractPayload,
    DeliveryStageConsumerRefusedFormCase, DeliveryStageConsumerValueRefusalCase,
    DeliveryStageContractError, DeliveryStageContractSection, DeliveryStageOutputDefect,
};
use super::mock::{
    DeliveryStageConsumerContractPayloadOverrides, DeliveryStageConsumerRefusedFormCaseOverrides,
    build_delivery_stage_call_deps, build_delivery_stage_consumer_contract_params,
    build_delivery_stage_consumer_contract_payload,
    build_delivery_stage_consumer_refused_form_case, build_delivery_stage_contract_deps,
};
use super::run_delivery_stage_consumer_contract;
use super::test::{
    ScriptedDeliveryStagePort, conformant_delivery_port, deps_with_port, output_for_selected_form,
    poll_to_ready,
};
use super::test_fixtures::{
    coherent_fresh_case, entitlement_scoped_grant_payload, full_member_declaration,
    unaccepted_evm_mint_plan_params, value_refusal_error_with_recovery,
};

fn build_malformed_mint_value_refusal_case(
    declaration: &crate::declaration::DeliveryStageMemberDeclaration,
) -> DeliveryStageConsumerValueRefusalCase {
    let mint_form = DeliveryStageFormDescriptor::Mint(build_mint_delivery_form(Default::default()));
    let base = coherent_fresh_case(declaration, mint_form);
    let mut runner = TestRunner::new(Config::with_cases(1));
    let malformed_stmt = arb_malformed_delivery_statement_product(
        DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset,
    )
    .new_tree(&mut runner)
    .expect("generate malformed delivery statement")
    .current();
    let payload = build_delivery_stage_port_payload(DeliveryStagePortPayloadOverrides {
        envelope: Some(DeliveryStageInvocationEnvelope::Fresh(
            DeliveryStageFreshInput::Mint(Box::new(build_mint_delivery_input(
                MintDeliveryInputOverrides {
                    delivery_statement: Some(malformed_stmt),
                    ..Default::default()
                },
            ))),
        )),
        ..Default::default()
    });
    DeliveryStageConsumerValueRefusalCase {
        plan_params: base.plan_params,
        port_params: base.port_params,
        payload,
    }
}

fn build_cd08_runtime_refused_form_case(
    declaration: &crate::declaration::DeliveryStageMemberDeclaration,
) -> DeliveryStageConsumerRefusedFormCase {
    let grant_form = DeliveryStageFormDescriptor::AssetScopeGrant(build_asset_scope_grant_form(
        Default::default(),
    ));
    let grant_base = coherent_fresh_case(declaration, grant_form);
    let runtime_payload = entitlement_scoped_grant_payload();
    let input_forms = match &runtime_payload.envelope {
        DeliveryStageInvocationEnvelope::Fresh(fresh) => extract_delivery_stage_input_forms(fresh),
        DeliveryStageInvocationEnvelope::ResumeByKey(_) => panic!("expected Fresh"),
    };
    DeliveryStageConsumerRefusedFormCase {
        plan_params: grant_base.plan_params,
        input_forms,
        port_params: Some(grant_base.port_params),
        runtime_payload: Some(runtime_payload),
        expect_entitlement_scope_grant_refusal: true,
    }
}

pub(super) fn consumer_port_accepting_valid_and_refusing_malformed() -> ScriptedDeliveryStagePort {
    ScriptedDeliveryStagePort::new(|params, payload| match &payload.envelope {
        DeliveryStageInvocationEnvelope::Fresh(DeliveryStageFreshInput::AssetScopeGrant(input))
            if input.holder_credential.form_descriptor().identity_scope()
                != IdentityScope::Asset =>
        {
            Err(value_refusal_error_with_recovery(
                DeliveryStageOperationKind::AssetScopeGrant,
                payload,
                true,
            ))
        }
        DeliveryStageInvocationEnvelope::Fresh(DeliveryStageFreshInput::Mint(input))
            if input
                .delivery_statement
                .decode_receipt(DeliveryStatementReceiptParams {
                    accepted_form: input.delivery_statement.form_descriptor(),
                })
                .is_err() =>
        {
            Err(value_refusal_error_with_recovery(
                DeliveryStageOperationKind::Mint,
                payload,
                false,
            ))
        }
        DeliveryStageInvocationEnvelope::Fresh(_)
        | DeliveryStageInvocationEnvelope::ResumeByKey(_) => {
            output_for_selected_form(params.selected_form)
        }
    })
}

pub(super) fn build_valid_consumer_payload(
    declaration: &DeliveryStageMemberDeclaration,
) -> DeliveryStageConsumerContractPayload {
    let accepted_cases: Vec<_> = declaration
        .accepted_forms()
        .iter()
        .copied()
        .map(|form| coherent_fresh_case(declaration, form))
        .collect();
    let mint_form = DeliveryStageFormDescriptor::Mint(build_mint_delivery_form(Default::default()));
    let bound_admitted_cases = vec![coherent_fresh_case(declaration, mint_form)];
    let acceptance_only_refusal = build_delivery_stage_consumer_refused_form_case(
        DeliveryStageConsumerRefusedFormCaseOverrides {
            plan_params: Some(unaccepted_evm_mint_plan_params()),
            input_forms: Some(build_delivery_stage_input_forms(Default::default())),
            ..Default::default()
        },
    );
    let refused_form_cases = vec![
        acceptance_only_refusal,
        build_cd08_runtime_refused_form_case(declaration),
    ];
    let value_refusal_cases = vec![build_malformed_mint_value_refusal_case(declaration)];
    DeliveryStageConsumerContractPayload {
        accepted_cases,
        bound_admitted_cases,
        refused_form_cases,
        value_refusal_cases,
    }
}

/// Covers: CD-01@v3, CD-02@v3, CD-04@v3, CD-05@v3, CD-06@v3, CD-08@v3, BRANCH-CONSUMER-EMPTY-OR-UNREGISTERED
/// Contract: run_delivery_stage_consumer_contract checks all four sections for emptiness in DeliveryStageContractSection::ALL order and refuses unregistered members with UnregisteredMember.
/// Arrange: four payloads each emptying one section in turn, plus empty deps with a non-empty payload.
/// Act: invoke run_delivery_stage_consumer_contract on all five cases.
/// Assert: each empty section returns EmptySection naming that exact section, and unregistered deps returns UnregisteredMember(SettlementDelivery).
#[test]
fn consumer_contract_refuses_empty_sections_and_unregistered_member() {
    // Arrange
    let runner: DeliveryStageConsumerContractFn = run_delivery_stage_consumer_contract;
    let declaration = full_member_declaration(false);
    let call_deps = deps_with_port(conformant_delivery_port());
    let contract_deps = build_delivery_stage_contract_deps(&call_deps, Default::default());
    let empty_deps = build_delivery_stage_call_deps(Default::default());
    let empty_contract_deps = build_delivery_stage_contract_deps(&empty_deps, Default::default());
    let params = build_delivery_stage_consumer_contract_params(&declaration, Default::default());

    // Act
    let err_acc = poll_to_ready(runner(
        &contract_deps,
        params,
        build_delivery_stage_consumer_contract_payload(
            DeliveryStageConsumerContractPayloadOverrides {
                accepted_cases: Some(vec![]),
                ..Default::default()
            },
        ),
    ))
    .expect_err("empty accepted_cases must fail");
    let err_bnd = poll_to_ready(runner(
        &contract_deps,
        params,
        build_delivery_stage_consumer_contract_payload(
            DeliveryStageConsumerContractPayloadOverrides {
                bound_admitted_cases: Some(vec![]),
                ..Default::default()
            },
        ),
    ))
    .expect_err("empty bound_admitted_cases must fail");
    let err_ref = poll_to_ready(runner(
        &contract_deps,
        params,
        build_delivery_stage_consumer_contract_payload(
            DeliveryStageConsumerContractPayloadOverrides {
                refused_form_cases: Some(vec![]),
                ..Default::default()
            },
        ),
    ))
    .expect_err("empty refused_form_cases must fail");
    let err_val = poll_to_ready(runner(
        &contract_deps,
        params,
        build_delivery_stage_consumer_contract_payload(
            DeliveryStageConsumerContractPayloadOverrides {
                value_refusal_cases: Some(vec![]),
                ..Default::default()
            },
        ),
    ))
    .expect_err("empty value_refusal_cases must fail");
    let err_unreg = poll_to_ready(runner(
        &empty_contract_deps,
        params,
        build_delivery_stage_consumer_contract_payload(Default::default()),
    ))
    .expect_err("unregistered member must fail");

    // Assert
    assert_eq!(
        err_acc,
        DeliveryStageContractError::EmptySection {
            section: DeliveryStageContractSection::Accepted,
        }
    );
    assert_eq!(
        err_bnd,
        DeliveryStageContractError::EmptySection {
            section: DeliveryStageContractSection::BoundAdmitted,
        }
    );
    assert_eq!(
        err_ref,
        DeliveryStageContractError::EmptySection {
            section: DeliveryStageContractSection::RefusedForm,
        }
    );
    assert_eq!(
        err_val,
        DeliveryStageContractError::EmptySection {
            section: DeliveryStageContractSection::ValueRefusal,
        }
    );
    assert_eq!(
        err_unreg,
        DeliveryStageContractError::UnregisteredMember {
            identifier: DeliveryStageIdentifier::SettlementDelivery,
        }
    );
} // consumer_contract_refuses_empty_sections_and_unregistered_member

/// Covers: CD-01@v3, CD-03@v3, BRANCH-CONSUMER-ACCEPTED-OR-BOUND-FAILED
/// Contract: run_delivery_stage_consumer_contract surfaces accepted-section delegation failures and BoundAdmitted parity, acceptance, call, and output-defect failures.
/// Arrange: valid consumer payloads mutated in turn to trigger (a) accepted-section MissingDeclaredFormCoverage, (b) BoundAdmitted PortPlanParamsMismatch, (c) BoundAdmittedAcceptanceRefused, (d) BoundAdmittedCallFailed, and (e) BoundAdmittedOutputDefect.
/// Act: invoke run_delivery_stage_consumer_contract for each mutation.
/// Assert: each run resolves to the exact expected DeliveryStageContractError variant.
#[test]
fn consumer_contract_surfaces_accepted_and_bound_admitted_failures() {
    // Arrange
    let declaration = full_member_declaration(false);
    let params = build_delivery_stage_consumer_contract_params(&declaration, Default::default());
    let call_deps = deps_with_port(consumer_port_accepting_valid_and_refusing_malformed());
    let contract_deps = build_delivery_stage_contract_deps(&call_deps, Default::default());

    let mut partial_acc = build_valid_consumer_payload(&declaration);
    let covered_first = partial_acc.accepted_cases[0].port_params.selected_form;
    partial_acc.accepted_cases.truncate(1);
    let expected_first_missing = declaration
        .accepted_forms()
        .iter()
        .copied()
        .find(|f| *f != covered_first)
        .expect("at least one uncovered declared form");

    let mut bad_bnd_parity = build_valid_consumer_payload(&declaration);
    bad_bnd_parity.bound_admitted_cases[0]
        .port_params
        .enforces_delivery_only_ownership_guard = false;

    let mut bad_bnd_acc = build_valid_consumer_payload(&declaration);
    let bad_plan = unaccepted_evm_mint_plan_params();
    let expected_bad_form = bad_plan.selected_form;
    bad_bnd_acc.bound_admitted_cases[0]
        .port_params
        .selected_form = bad_plan.selected_form;
    bad_bnd_acc.bound_admitted_cases[0].port_params.release_form = bad_plan.release_form;
    bad_bnd_acc.bound_admitted_cases[0]
        .port_params
        .compatibility_statement_form = bad_plan.compatibility_statement_form;
    bad_bnd_acc.bound_admitted_cases[0]
        .port_params
        .expected_verifier_form = bad_plan.expected_verifier_form;
    bad_bnd_acc.bound_admitted_cases[0].plan_params = bad_plan;

    let mut count_d = 0usize;
    let fail_9th_deps = deps_with_port(ScriptedDeliveryStagePort::new(move |p, _| {
        count_d = count_d.saturating_add(1);
        if count_d == 9 {
            return Err(DeliveryStageError::from_live_lease_conflict(
                LiveLeaseConflictErrorParams {
                    operation_kind: p.selected_form.operation_kind(),
                    unconsumed_inputs: None,
                },
            ));
        }
        output_for_selected_form(p.selected_form)
    }));
    let fail_9th_contract_deps =
        build_delivery_stage_contract_deps(&fail_9th_deps, Default::default());

    let mut count_e = 0usize;
    let defect_9th_deps = deps_with_port(ScriptedDeliveryStagePort::new(move |p, _| {
        count_e = count_e.saturating_add(1);
        if count_e == 9 {
            return Ok(DeliveryStageOutput::ArchiveEnvelopePickup(Box::new(
                build_archive_envelope_pickup_output(Default::default()),
            )));
        }
        output_for_selected_form(p.selected_form)
    }));
    let defect_9th_contract_deps =
        build_delivery_stage_contract_deps(&defect_9th_deps, Default::default());

    // Act
    let err_acc = poll_to_ready(run_delivery_stage_consumer_contract(
        &contract_deps,
        params,
        partial_acc,
    ))
    .expect_err("incomplete accepted section must fail");
    let err_bnd_parity = poll_to_ready(run_delivery_stage_consumer_contract(
        &contract_deps,
        params,
        bad_bnd_parity,
    ))
    .expect_err("BoundAdmitted parity mismatch must fail");
    let err_bnd_acc = poll_to_ready(run_delivery_stage_consumer_contract(
        &contract_deps,
        params,
        bad_bnd_acc,
    ))
    .expect_err("BoundAdmitted acceptance failure must fail");
    let err_bnd_call = poll_to_ready(run_delivery_stage_consumer_contract(
        &fail_9th_contract_deps,
        params,
        build_valid_consumer_payload(&declaration),
    ))
    .expect_err("BoundAdmitted call failure must fail");
    let err_bnd_defect = poll_to_ready(run_delivery_stage_consumer_contract(
        &defect_9th_contract_deps,
        params,
        build_valid_consumer_payload(&declaration),
    ))
    .expect_err("BoundAdmitted output defect must fail");

    // Assert
    assert_eq!(
        err_acc,
        DeliveryStageContractError::MissingDeclaredFormCoverage {
            missing_form: expected_first_missing,
        }
    );
    assert_eq!(
        err_bnd_parity,
        DeliveryStageContractError::PortPlanParamsMismatch {
            section: DeliveryStageContractSection::BoundAdmitted,
            case_index: 0,
        }
    );
    assert_eq!(
        err_bnd_acc,
        DeliveryStageContractError::BoundAdmittedAcceptanceRefused {
            case_index: 0,
            refusal: Box::new(DeliveryStageCompositionRefusal::UnacceptedDeliveryForm {
                member_id: DeliveryStageIdentifier::SettlementDelivery,
                form: expected_bad_form,
            }),
        }
    );
    assert_eq!(
        err_bnd_call,
        DeliveryStageContractError::BoundAdmittedCallFailed {
            case_index: 0,
            error: Box::new(DeliveryStageError::from_live_lease_conflict(
                LiveLeaseConflictErrorParams {
                    operation_kind: DeliveryStageOperationKind::Mint,
                    unconsumed_inputs: None,
                },
            )),
        }
    );
    assert_eq!(
        err_bnd_defect,
        DeliveryStageContractError::BoundAdmittedOutputDefect {
            case_index: 0,
            defect: DeliveryStageOutputDefect::OutputArmMismatch,
        }
    );
} // consumer_contract_surfaces_accepted_and_bound_admitted_failures

/// Covers: CD-01@v3, CD-02@v3, CD-03@v3, CD-04@v3, CD-05@v3, CD-06@v3, CD-08@v3, BRANCH-CONSUMER-SUCCESS
/// Contract: run_delivery_stage_consumer_contract passes when all four sections (accepted_cases, bound_admitted_cases, refused_form_cases including runtime CD-08 grant refusal, and arb_malformed_* value_refusal_cases) satisfy acceptance, conformance, ValueRefusal, secret-free diagnostics, and KMAC256 single-use move recovery.
/// Arrange: full 8-form member declaration, conformant port refusing CD-08 entitlement-scope grants and malformed delivery statements with intact move recovery, and a complete 4-section consumer payload.
/// Act: invoke run_delivery_stage_consumer_contract.
/// Assert: resolves to Ok with exact counts (8 accepted, 1 bound_admitted, 2 refused_form, 1 runtime_refused_form, 1 value_refusal, 2 single_use_recoveries) and full declared form and operation sets.
#[test]
fn consumer_contract_passes_complete_four_section_suite() {
    // Arrange
    let declaration = full_member_declaration(false);
    let call_deps = deps_with_port(consumer_port_accepting_valid_and_refusing_malformed());
    let contract_deps = build_delivery_stage_contract_deps(&call_deps, Default::default());
    let params = build_delivery_stage_consumer_contract_params(&declaration, Default::default());
    let payload = build_valid_consumer_payload(&declaration);

    // Act
    let summary = poll_to_ready(run_delivery_stage_consumer_contract(
        &contract_deps,
        params,
        payload,
    ))
    .expect("complete conformant consumer suite must succeed");

    // Assert
    assert_eq!(summary.accepted_cases_verified, 8);
    assert_eq!(summary.bound_admitted_cases_verified, 1);
    assert_eq!(summary.refused_form_cases_verified, 2);
    assert_eq!(summary.runtime_refused_form_cases_verified, 1);
    assert_eq!(summary.value_refusal_cases_verified, 1);
    assert_eq!(summary.single_use_recoveries_verified, 2);
    assert_eq!(summary.verified_forms, *declaration.accepted_forms());
    assert_eq!(
        summary.verified_operations,
        BTreeSet::from(DeliveryStageOperationKind::ALL)
    );
} // consumer_contract_passes_complete_four_section_suite
