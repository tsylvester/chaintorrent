//! Unit tests verifying `run_delivery_stage_consumer_contract` `RefusedForm`, `CD-08` entitlement-scope grant, and `ValueRefusal` violations (`CD-01`, `CD-03`, `CD-05`, `CD-08`).

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;
use protocol_products::credential_forms::{CredentialForm, IdentityScope};
use protocol_products::delivery_statements::DeliveryStatementReceiptParams;

use crate::acceptance::{DeliveryStageCompositionRefusal, build_delivery_stage_output_forms};
use crate::declaration::{
    DeliveryStageFormDescriptor, DeliveryStageIdentifier, DeliveryStageOperationKind,
    build_mint_delivery_form,
};
use crate::error::{
    DeliveryStageCapabilityIdentifier, DeliveryStageDisposition, DeliveryStageError,
    DeliveryStageRecoveryAction, EntitlementScopeGrantRefusalErrorParams,
    PreEffectDeliveryDisposition, PreEffectMemberErrorParams, ReceiptFormRefusalErrorParams,
};
use crate::port::{
    DeliveryStageFreshInput, DeliveryStageInvocationEnvelope, build_delivery_stage_port_params,
};

use super::interface::{
    DeliveryStageConsumerValueRefusalCase, DeliveryStageContractError, DeliveryStageContractSection,
};
use super::mock::{
    build_delivery_stage_consumer_contract_params, build_delivery_stage_consumer_refused_form_case,
    build_delivery_stage_contract_deps,
};
use super::run_delivery_stage_consumer_contract;
use super::test::{
    SampleConcreteMemberError, ScriptedDeliveryStagePort, conformant_delivery_port, deps_with_port,
    output_for_selected_form, poll_to_ready,
};
use super::test_consumer_contract::{
    build_valid_consumer_payload, consumer_port_accepting_valid_and_refusing_malformed,
};
use super::test_fixtures::{
    coherent_resume_case, entitlement_scoped_grant_payload, full_member_declaration,
    opaque_value_refusal_with_recovery, unaccepted_evm_mint_plan_params,
    value_refusal_error_with_recovery,
};

/// Covers: CD-05@v3, CD-08@v3, BRANCH-CONSUMER-REFUSED-FORM-VIOLATION
/// Contract: run_delivery_stage_consumer_contract refuses unexpectedly admitted refused-form cases, payload/flag mismatches, missing CD-08 runtime coverage, runtime Ok(_), wrong CD-08 refusal detail, and single-use recovery mismatch.
/// Arrange: valid consumer payloads mutated across each refused-form violation condition.
/// Act: invoke run_delivery_stage_consumer_contract for each violation.
/// Assert: each violation resolves to its exact DeliveryStageContractError variant.
#[test]
fn consumer_contract_detects_all_refused_form_and_cd08_violations() {
    // Arrange
    let declaration = full_member_declaration(false);
    let params = build_delivery_stage_consumer_contract_params(&declaration, Default::default());
    let ok_deps = deps_with_port(consumer_port_accepting_valid_and_refusing_malformed());
    let ok_cdeps = build_delivery_stage_contract_deps(&ok_deps, Default::default());

    // Act
    let mut p1 = build_valid_consumer_payload(&declaration);
    p1.refused_form_cases[0] = build_delivery_stage_consumer_refused_form_case(Default::default());
    let e1 = poll_to_ready(run_delivery_stage_consumer_contract(&ok_cdeps, params, p1))
        .expect_err("admitted refused_form case must fail");

    let mut p2 = build_valid_consumer_payload(&declaration);
    p2.refused_form_cases[0].port_params =
        Some(build_delivery_stage_port_params(Default::default()));
    let e2 = poll_to_ready(run_delivery_stage_consumer_contract(&ok_cdeps, params, p2))
        .expect_err("asymmetric port_params/runtime_payload must fail");

    let mut p3 = build_valid_consumer_payload(&declaration);
    p3.refused_form_cases[0].expect_entitlement_scope_grant_refusal = true;
    let e3 = poll_to_ready(run_delivery_stage_consumer_contract(&ok_cdeps, params, p3))
        .expect_err("expect_entitlement_scope_grant_refusal on non-CD-08 refusal must fail");

    let mut p4 = build_valid_consumer_payload(&declaration);
    p4.refused_form_cases.truncate(1);
    let e4 = poll_to_ready(run_delivery_stage_consumer_contract(&ok_cdeps, params, p4))
        .expect_err("missing CD-08 runtime grant refusal coverage must fail");

    let succ_deps = deps_with_port(conformant_delivery_port());
    let succ_cdeps = build_delivery_stage_contract_deps(&succ_deps, Default::default());
    let e5 = poll_to_ready(run_delivery_stage_consumer_contract(
        &succ_cdeps,
        params,
        build_valid_consumer_payload(&declaration),
    ))
    .expect_err("RefusedForm runtime Ok must fail");

    let wrong_detail_deps = deps_with_port(ScriptedDeliveryStagePort::new(|p, payload| {
        if let DeliveryStageInvocationEnvelope::Fresh(DeliveryStageFreshInput::AssetScopeGrant(
            ref input,
        )) = payload.envelope
            && input.holder_credential.form_descriptor().identity_scope() != IdentityScope::Asset
        {
            return Err(value_refusal_error_with_recovery(
                DeliveryStageOperationKind::AssetScopeGrant,
                payload,
                false,
            ));
        }
        output_for_selected_form(p.selected_form)
    }));
    let wrong_detail_cdeps =
        build_delivery_stage_contract_deps(&wrong_detail_deps, Default::default());
    let e6 = poll_to_ready(run_delivery_stage_consumer_contract(
        &wrong_detail_cdeps,
        params,
        build_valid_consumer_payload(&declaration),
    ))
    .expect_err("wrong CD-08 refusal kind must fail");

    let drop_recovery_deps = deps_with_port(ScriptedDeliveryStagePort::new(|p, payload| {
        if let DeliveryStageInvocationEnvelope::Fresh(DeliveryStageFreshInput::AssetScopeGrant(
            ref input,
        )) = payload.envelope
            && input.holder_credential.form_descriptor().identity_scope() != IdentityScope::Asset
        {
            return Err(DeliveryStageError::from_entitlement_scope_grant_refusal(
                EntitlementScopeGrantRefusalErrorParams {
                    credential_form: CredentialForm::BonehBoyenBls12_381Entitlement,
                    unconsumed_inputs: None,
                },
            ));
        }
        output_for_selected_form(p.selected_form)
    }));
    let drop_recovery_cdeps =
        build_delivery_stage_contract_deps(&drop_recovery_deps, Default::default());
    let e7 = poll_to_ready(run_delivery_stage_consumer_contract(
        &drop_recovery_cdeps,
        params,
        build_valid_consumer_payload(&declaration),
    ))
    .expect_err("dropped single-use inputs must fail");

    // Assert
    assert_eq!(
        e1,
        DeliveryStageContractError::RefusedFormUnexpectedlyAdmitted {
            case_index: 0,
            output_forms: Box::new(build_delivery_stage_output_forms(Default::default())),
        }
    );
    assert_eq!(
        e2,
        DeliveryStageContractError::RefusedFormPayloadMismatch { case_index: 0 }
    );
    assert_eq!(
        e3,
        DeliveryStageContractError::RefusedFormPayloadMismatch { case_index: 0 }
    );
    assert_eq!(
        e4,
        DeliveryStageContractError::MissingEntitlementScopeGrantRefusalCoverage
    );
    assert_eq!(
        e5,
        DeliveryStageContractError::RefusedFormCallSucceeded { case_index: 1 }
    );
    assert_eq!(
        e6,
        DeliveryStageContractError::UnexpectedRefusalDetail {
            section: DeliveryStageContractSection::RefusedForm,
            case_index: 1,
            error: Box::new(value_refusal_error_with_recovery(
                DeliveryStageOperationKind::AssetScopeGrant,
                entitlement_scoped_grant_payload(),
                false,
            )),
        }
    );
    assert_eq!(
        e7,
        DeliveryStageContractError::SingleUseRecoveryMismatch {
            section: DeliveryStageContractSection::RefusedForm,
            case_index: 1,
        }
    );
} // consumer_contract_detects_all_refused_form_and_cd08_violations

/// Covers: CD-01@v3, CD-03@v3, BRANCH-CONSUMER-VALUE-REFUSAL-VIOLATION
/// Contract: run_delivery_stage_consumer_contract detects ValueRefusal ResumeByKey/parity mismatch, acceptance refusal, runtime Ok(_), wrong disposition, diagnostic secret leak, and single-use recovery mismatch.
/// Arrange: valid consumer payloads mutated across each ValueRefusal violation condition (including leaking raw IssuanceSecret hex into an opaque member error and dropping single-use recovery).
/// Act: invoke run_delivery_stage_consumer_contract for each violation.
/// Assert: each violation resolves to its exact DeliveryStageContractError variant.
#[test]
fn consumer_contract_detects_all_value_refusal_violations() {
    // Arrange
    let declaration = full_member_declaration(false);
    let params = build_delivery_stage_consumer_contract_params(&declaration, Default::default());
    let ok_deps = deps_with_port(consumer_port_accepting_valid_and_refusing_malformed());
    let ok_cdeps = build_delivery_stage_contract_deps(&ok_deps, Default::default());
    let mint_form = DeliveryStageFormDescriptor::Mint(build_mint_delivery_form(Default::default()));

    // Act
    let mut p1 = build_valid_consumer_payload(&declaration);
    let resume_case = coherent_resume_case(
        &declaration,
        mint_form,
        ExecutionIdempotencyScopeKind::StageExecution,
    );
    p1.value_refusal_cases[0] = DeliveryStageConsumerValueRefusalCase {
        plan_params: resume_case.plan_params,
        port_params: resume_case.port_params,
        payload: resume_case.payload,
    };
    let e1 = poll_to_ready(run_delivery_stage_consumer_contract(&ok_cdeps, params, p1))
        .expect_err("ResumeByKey in value_refusal_cases must fail");

    let mut p2 = build_valid_consumer_payload(&declaration);
    let bad_plan = unaccepted_evm_mint_plan_params();
    let expected_bad_form = bad_plan.selected_form;
    p2.value_refusal_cases[0].port_params.selected_form = bad_plan.selected_form;
    p2.value_refusal_cases[0].port_params.release_form = bad_plan.release_form;
    p2.value_refusal_cases[0]
        .port_params
        .compatibility_statement_form = bad_plan.compatibility_statement_form;
    p2.value_refusal_cases[0].port_params.expected_verifier_form = bad_plan.expected_verifier_form;
    p2.value_refusal_cases[0].plan_params = bad_plan;
    let e2 = poll_to_ready(run_delivery_stage_consumer_contract(&ok_cdeps, params, p2))
        .expect_err("unaccepted form in value_refusal_cases must fail");

    let succ_val_deps = deps_with_port(ScriptedDeliveryStagePort::new(|p, payload| {
        if let DeliveryStageInvocationEnvelope::Fresh(DeliveryStageFreshInput::AssetScopeGrant(
            ref input,
        )) = payload.envelope
            && input.holder_credential.form_descriptor().identity_scope() != IdentityScope::Asset
        {
            return Err(value_refusal_error_with_recovery(
                DeliveryStageOperationKind::AssetScopeGrant,
                payload,
                true,
            ));
        }
        output_for_selected_form(p.selected_form)
    }));
    let succ_val_cdeps = build_delivery_stage_contract_deps(&succ_val_deps, Default::default());
    let e3 = poll_to_ready(run_delivery_stage_consumer_contract(
        &succ_val_cdeps,
        params,
        build_valid_consumer_payload(&declaration),
    ))
    .expect_err("ValueRefusal runtime Ok must fail");

    let wrong_disp_deps = deps_with_port(ScriptedDeliveryStagePort::new(
        |p, payload| match &payload.envelope {
            DeliveryStageInvocationEnvelope::Fresh(DeliveryStageFreshInput::AssetScopeGrant(
                input,
            )) if input.holder_credential.form_descriptor().identity_scope()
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
                Err(DeliveryStageError::from_pre_effect_member_source(
                    PreEffectMemberErrorParams {
                        disposition: PreEffectDeliveryDisposition::PreEffectFailure,
                        operation_kind: DeliveryStageOperationKind::Mint,
                        failed_capability: DeliveryStageCapabilityIdentifier::ReceiptAcceptance,
                        recovery_action: DeliveryStageRecoveryAction::AlignAcceptedFormAndRetry,
                        source: Box::new(SampleConcreteMemberError {
                            detail: String::from("wrong-disposition"),
                        }),
                        unconsumed_inputs: None,
                    },
                ))
            }
            DeliveryStageInvocationEnvelope::Fresh(_)
            | DeliveryStageInvocationEnvelope::ResumeByKey(_) => {
                output_for_selected_form(p.selected_form)
            }
        },
    ));
    let wrong_disp_cdeps = build_delivery_stage_contract_deps(&wrong_disp_deps, Default::default());
    let e4 = poll_to_ready(run_delivery_stage_consumer_contract(
        &wrong_disp_cdeps,
        params,
        build_valid_consumer_payload(&declaration),
    ))
    .expect_err("wrong ValueRefusal disposition must fail");

    let leaky_deps = deps_with_port(ScriptedDeliveryStagePort::new(|p, payload| match &payload
        .envelope
    {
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
            let secret_hex: String = input
                .issuance_secret
                .expose_for_custody()
                .expect("custody bytes")
                .iter()
                .take(16)
                .map(|b| format!("{b:02x}"))
                .collect();
            Err(opaque_value_refusal_with_recovery(
                DeliveryStageOperationKind::Mint,
                payload,
                format!("leaked-secret:{secret_hex}"),
            ))
        }
        DeliveryStageInvocationEnvelope::Fresh(_)
        | DeliveryStageInvocationEnvelope::ResumeByKey(_) => {
            output_for_selected_form(p.selected_form)
        }
    }));
    let leaky_cdeps = build_delivery_stage_contract_deps(&leaky_deps, Default::default());
    let e5 = poll_to_ready(run_delivery_stage_consumer_contract(
        &leaky_cdeps,
        params,
        build_valid_consumer_payload(&declaration),
    ))
    .expect_err("secret leak in error diagnostics must fail");

    let drop_val_deps = deps_with_port(ScriptedDeliveryStagePort::new(|p, payload| match &payload
        .envelope
    {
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
            Err(DeliveryStageError::from_receipt_form_refusal(
                ReceiptFormRefusalErrorParams {
                    operation_kind: DeliveryStageOperationKind::Mint,
                    expected_slot: crate::declaration::DeliveryStageInputSlot::DeliveryStatement,
                    rejected_form: None,
                    unconsumed_inputs: None,
                },
            ))
        }
        DeliveryStageInvocationEnvelope::Fresh(_)
        | DeliveryStageInvocationEnvelope::ResumeByKey(_) => {
            output_for_selected_form(p.selected_form)
        }
    }));
    let drop_val_cdeps = build_delivery_stage_contract_deps(&drop_val_deps, Default::default());
    let e6 = poll_to_ready(run_delivery_stage_consumer_contract(
        &drop_val_cdeps,
        params,
        build_valid_consumer_payload(&declaration),
    ))
    .expect_err("dropped single-use inputs in ValueRefusal must fail");

    // Assert
    assert_eq!(
        e1,
        DeliveryStageContractError::PortPlanParamsMismatch {
            section: DeliveryStageContractSection::ValueRefusal,
            case_index: 0,
        }
    );
    assert_eq!(
        e2,
        DeliveryStageContractError::ValueRefusalAcceptanceRefused {
            case_index: 0,
            refusal: Box::new(DeliveryStageCompositionRefusal::UnacceptedDeliveryForm {
                member_id: DeliveryStageIdentifier::SettlementDelivery,
                form: expected_bad_form,
            }),
        }
    );
    assert_eq!(
        e3,
        DeliveryStageContractError::ValueRefusalCallSucceeded { case_index: 0 }
    );
    let expected_e4_error =
        DeliveryStageError::from_pre_effect_member_source(PreEffectMemberErrorParams {
            disposition: PreEffectDeliveryDisposition::PreEffectFailure,
            operation_kind: DeliveryStageOperationKind::Mint,
            failed_capability: DeliveryStageCapabilityIdentifier::ReceiptAcceptance,
            recovery_action: DeliveryStageRecoveryAction::AlignAcceptedFormAndRetry,
            source: Box::new(SampleConcreteMemberError {
                detail: String::from("wrong-disposition"),
            }),
            unconsumed_inputs: None,
        });
    let DeliveryStageContractError::UnexpectedErrorDisposition {
        section: DeliveryStageContractSection::ValueRefusal,
        case_index: 0,
        expected_disposition: DeliveryStageDisposition::ValueRefusal,
        error: e4_error,
    } = e4
    else {
        panic!("expected UnexpectedErrorDisposition, got {e4:?}");
    };
    assert_eq!(*e4_error, expected_e4_error);
    assert_eq!(
        e4_error.downcast_member_source::<SampleConcreteMemberError>(),
        Some(&SampleConcreteMemberError {
            detail: String::from("wrong-disposition"),
        })
    );
    assert_eq!(
        e5,
        DeliveryStageContractError::ErrorDiagnosticSecretLeak {
            section: DeliveryStageContractSection::ValueRefusal,
            case_index: 0,
        }
    );
    assert_eq!(
        e6,
        DeliveryStageContractError::SingleUseRecoveryMismatch {
            section: DeliveryStageContractSection::ValueRefusal,
            case_index: 0,
        }
    );
} // consumer_contract_detects_all_value_refusal_violations
