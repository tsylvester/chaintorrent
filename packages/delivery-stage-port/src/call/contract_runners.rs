//! `#[cfg(any(test, feature = "test-support"))]` reusable [`run_delivery_stage_producer_contract`] and [`run_delivery_stage_consumer_contract`] runners (`CD-01` to `CD-06`, `CD-08`).

use std::collections::BTreeSet;

use crate::acceptance::{
    DeliveryStageCompositionRefusal, DeliveryStagePlanParams, admit_delivery_stage_composition,
};
use crate::declaration::{
    DeliveryStageFormDescriptor, DeliveryStageMemberDeclaration, DeliveryStageOperationKind,
};
use crate::error::{DeliveryStageDisposition, DeliveryStageRefusalKind};
use crate::port::{DeliveryStageInvocationEnvelope, DeliveryStagePortParams};

use super::call_dispatch::{call_delivery_stage, is_execution_scope_allowed_for_resume};
use super::contract_forms_and_recovery::extract_delivery_stage_input_forms;
use super::contract_output_check::{OutputVerificationContext, verify_delivery_output};
use super::contract_recovery::{
    snapshot_fresh_single_use_inputs, text_contains_secret_leak, verify_recovered_inputs,
};
use super::interface::DeliveryStageCallParams;
use super::interface_contract::{
    DeliveryStageConsumerContractFuture, DeliveryStageConsumerContractParams,
    DeliveryStageConsumerContractPayload, DeliveryStageConsumerContractSuccessReturn,
    DeliveryStageContractDeps, DeliveryStageContractError, DeliveryStageContractSection,
    DeliveryStageProducerCase, DeliveryStageProducerContractFuture,
    DeliveryStageProducerContractParams, DeliveryStageProducerContractPayload,
    DeliveryStageProducerContractSuccessReturn,
};

fn port_params_align_with_plan_and_declaration(
    declaration: &DeliveryStageMemberDeclaration,
    plan_params: &DeliveryStagePlanParams,
    port_params: &DeliveryStagePortParams,
) -> bool {
    if port_params.selected_form != plan_params.selected_form
        || port_params.release_form != plan_params.release_form
        || port_params.compatibility_statement_form != plan_params.compatibility_statement_form
        || port_params.expected_verifier_form != plan_params.expected_verifier_form
        || port_params.enforces_delivery_only_ownership_guard
            != plan_params
                .finality_ordering
                .enforces_delivery_only_ownership_guard
    {
        return false;
    }
    let op = port_params.selected_form.operation_kind();
    declaration.finality_for_operation(op) == Some(port_params.finality)
}

fn checked_inc(counter: &mut usize) {
    *counter = counter.checked_add(1).unwrap_or(usize::MAX);
}

struct VerifiedCaseRecord {
    is_fresh: bool,
    verified_form: Option<DeliveryStageFormDescriptor>,
    operation_kind: DeliveryStageOperationKind,
}

async fn verify_admitted_case(
    deps: &DeliveryStageContractDeps<'_>,
    declaration: &DeliveryStageMemberDeclaration,
    section: DeliveryStageContractSection,
    case_index: usize,
    case: DeliveryStageProducerCase,
) -> Result<VerifiedCaseRecord, DeliveryStageContractError> {
    if !port_params_align_with_plan_and_declaration(
        declaration,
        &case.plan_params,
        &case.port_params,
    ) {
        return Err(DeliveryStageContractError::PortPlanParamsMismatch {
            section,
            case_index,
        });
    }
    let selected_form = case.port_params.selected_form;
    let operation_kind = selected_form.operation_kind();
    let expected_record_version = case.port_params.finality.outcome_record_version();

    let (is_fresh, resume_scope, admitted_output_forms) = match &case.payload.envelope {
        DeliveryStageInvocationEnvelope::Fresh(fresh_input) => {
            let input_forms = extract_delivery_stage_input_forms(fresh_input);
            match admit_delivery_stage_composition(declaration, case.plan_params, input_forms) {
                Ok(output_forms) => (true, None, Some(output_forms)),
                Err(refusal) => {
                    return Err(match section {
                        DeliveryStageContractSection::Accepted
                        | DeliveryStageContractSection::RefusedForm
                        | DeliveryStageContractSection::ValueRefusal => {
                            DeliveryStageContractError::ProducerAcceptanceRefused {
                                case_index,
                                refusal: Box::new(refusal),
                            }
                        }
                        DeliveryStageContractSection::BoundAdmitted => {
                            DeliveryStageContractError::BoundAdmittedAcceptanceRefused {
                                case_index,
                                refusal: Box::new(refusal),
                            }
                        }
                    });
                }
            }
        }
        DeliveryStageInvocationEnvelope::ResumeByKey(resume_req) => {
            let scope = case.payload.idempotency_key.execution_scope_kind();
            if !declaration.accepts_form(selected_form)
                || resume_req.operation_kind != operation_kind
                || !is_execution_scope_allowed_for_resume(scope, case.port_params.finality)
            {
                return Err(DeliveryStageContractError::PortPlanParamsMismatch {
                    section,
                    case_index,
                });
            }
            (false, Some(scope), None)
        }
    };

    let call_params = DeliveryStageCallParams {
        identifier: declaration.member_id(),
        port_params: case.port_params,
    };
    let output = match call_delivery_stage(deps.call_deps, call_params, case.payload).await {
        Ok(output) => output,
        Err(error) => {
            return Err(match section {
                DeliveryStageContractSection::Accepted
                | DeliveryStageContractSection::RefusedForm
                | DeliveryStageContractSection::ValueRefusal => {
                    DeliveryStageContractError::ProducerCallFailed {
                        case_index,
                        error: Box::new(error),
                    }
                }
                DeliveryStageContractSection::BoundAdmitted => {
                    DeliveryStageContractError::BoundAdmittedCallFailed {
                        case_index,
                        error: Box::new(error),
                    }
                }
            });
        }
    };

    if let Err(defect) = verify_delivery_output(
        OutputVerificationContext {
            selected_form,
            expected_record_version,
            resume_scope,
            admitted_output_forms: admitted_output_forms.as_ref(),
        },
        &output,
    ) {
        return Err(match section {
            DeliveryStageContractSection::Accepted
            | DeliveryStageContractSection::RefusedForm
            | DeliveryStageContractSection::ValueRefusal => {
                DeliveryStageContractError::ProducerOutputDefect { case_index, defect }
            }
            DeliveryStageContractSection::BoundAdmitted => {
                DeliveryStageContractError::BoundAdmittedOutputDefect { case_index, defect }
            }
        });
    }

    Ok(VerifiedCaseRecord {
        is_fresh,
        verified_form: if is_fresh { Some(selected_form) } else { None },
        operation_kind,
    })
}

/// Reusable `test-support` producer-contract runner verifying acceptance, `call_delivery_stage` execution, product `decode_receipt` conformance, custody/hygiene invariants, and complete declared-form coverage (`CD-01` to `CD-06`, `CD-08`).
pub fn run_delivery_stage_producer_contract<'a>(
    deps: &'a DeliveryStageContractDeps<'a>,
    params: DeliveryStageProducerContractParams<'a>,
    payload: DeliveryStageProducerContractPayload,
) -> DeliveryStageProducerContractFuture<'a> {
    Box::pin(async move {
        if payload.cases.is_empty() {
            return Err(DeliveryStageContractError::EmptySection {
                section: DeliveryStageContractSection::Accepted,
            });
        }
        let member_id = params.declaration.member_id();
        if !deps.call_deps.members.contains_key(&member_id) {
            return Err(DeliveryStageContractError::UnregisteredMember {
                identifier: member_id,
            });
        }

        let mut cases_verified: usize = 0;
        let mut fresh_cases_verified: usize = 0;
        let mut resume_cases_verified: usize = 0;
        let mut verified_forms = BTreeSet::new();
        let mut verified_operations = BTreeSet::new();

        for (case_index, case) in payload.cases.into_iter().enumerate() {
            let record = verify_admitted_case(
                deps,
                params.declaration,
                DeliveryStageContractSection::Accepted,
                case_index,
                case,
            )
            .await?;
            checked_inc(&mut cases_verified);
            if record.is_fresh {
                checked_inc(&mut fresh_cases_verified);
            } else {
                checked_inc(&mut resume_cases_verified);
            }
            if let Some(form) = record.verified_form {
                verified_forms.insert(form);
            }
            verified_operations.insert(record.operation_kind);
        }

        if let Some(&missing_form) = params
            .declaration
            .accepted_forms()
            .difference(&verified_forms)
            .next()
        {
            return Err(DeliveryStageContractError::MissingDeclaredFormCoverage { missing_form });
        }

        Ok(DeliveryStageProducerContractSuccessReturn {
            cases_verified,
            fresh_cases_verified,
            resume_cases_verified,
            verified_forms,
            verified_operations,
        })
    })
}

/// Reusable `test-support` consumer-contract runner verifying accepted forms, boundary-exact cases, refused forms including `CD-08` entitlement-scope grant refusals, malformed-encoding `ValueRefusal` cases, diagnostic secret hygiene, and `KMAC256` single-use move recovery (`CD-01` to `CD-06`, `CD-08`).
pub fn run_delivery_stage_consumer_contract<'a>(
    deps: &'a DeliveryStageContractDeps<'a>,
    params: DeliveryStageConsumerContractParams<'a>,
    payload: DeliveryStageConsumerContractPayload,
) -> DeliveryStageConsumerContractFuture<'a> {
    Box::pin(async move {
        if payload.accepted_cases.is_empty() {
            return Err(DeliveryStageContractError::EmptySection {
                section: DeliveryStageContractSection::Accepted,
            });
        }
        if payload.bound_admitted_cases.is_empty() {
            return Err(DeliveryStageContractError::EmptySection {
                section: DeliveryStageContractSection::BoundAdmitted,
            });
        }
        if payload.refused_form_cases.is_empty() {
            return Err(DeliveryStageContractError::EmptySection {
                section: DeliveryStageContractSection::RefusedForm,
            });
        }
        if payload.value_refusal_cases.is_empty() {
            return Err(DeliveryStageContractError::EmptySection {
                section: DeliveryStageContractSection::ValueRefusal,
            });
        }
        let member_id = params.declaration.member_id();
        if !deps.call_deps.members.contains_key(&member_id) {
            return Err(DeliveryStageContractError::UnregisteredMember {
                identifier: member_id,
            });
        }

        let accepted_summary = run_delivery_stage_producer_contract(
            deps,
            DeliveryStageProducerContractParams {
                declaration: params.declaration,
            },
            DeliveryStageProducerContractPayload {
                cases: payload.accepted_cases,
            },
        )
        .await?;

        let mut verified_forms = accepted_summary.verified_forms;
        let mut verified_operations = accepted_summary.verified_operations;
        let mut bound_admitted_cases_verified: usize = 0;

        for (case_index, case) in payload.bound_admitted_cases.into_iter().enumerate() {
            let record = verify_admitted_case(
                deps,
                params.declaration,
                DeliveryStageContractSection::BoundAdmitted,
                case_index,
                case,
            )
            .await?;
            checked_inc(&mut bound_admitted_cases_verified);
            if let Some(form) = record.verified_form {
                verified_forms.insert(form);
            }
            verified_operations.insert(record.operation_kind);
        }

        let mut refused_form_cases_verified: usize = 0;
        let mut runtime_refused_form_cases_verified: usize = 0;
        let mut single_use_recoveries_verified: usize = 0;
        let mut saw_runtime_entitlement_grant_refusal = false;

        for (case_index, case) in payload.refused_form_cases.into_iter().enumerate() {
            match admit_delivery_stage_composition(
                params.declaration,
                case.plan_params,
                case.input_forms.clone(),
            ) {
                Ok(output_forms) => {
                    return Err(DeliveryStageContractError::RefusedFormUnexpectedlyAdmitted {
                        case_index,
                        output_forms: Box::new(output_forms),
                    });
                }
                Err(refusal) => {
                    if case.expect_entitlement_scope_grant_refusal
                        && !matches!(
                            refusal,
                            DeliveryStageCompositionRefusal::HolderAssistedGrantRefusedForEntitlementScope { .. }
                        )
                    {
                        return Err(DeliveryStageContractError::RefusedFormPayloadMismatch {
                            case_index,
                        });
                    }
                }
            }

            match (case.port_params, case.runtime_payload) {
                (None, None) => {
                    checked_inc(&mut refused_form_cases_verified);
                }
                (Some(_), None) | (None, Some(_)) => {
                    return Err(DeliveryStageContractError::RefusedFormPayloadMismatch {
                        case_index,
                    });
                }
                (Some(port_params), Some(runtime_payload)) => {
                    let DeliveryStageInvocationEnvelope::Fresh(ref fresh_input) =
                        runtime_payload.envelope
                    else {
                        return Err(DeliveryStageContractError::RefusedFormPayloadMismatch {
                            case_index,
                        });
                    };
                    if extract_delivery_stage_input_forms(fresh_input) != case.input_forms {
                        return Err(DeliveryStageContractError::RefusedFormPayloadMismatch {
                            case_index,
                        });
                    }
                    let Some(snapshot) = snapshot_fresh_single_use_inputs(fresh_input) else {
                        return Err(DeliveryStageContractError::RefusedFormPayloadMismatch {
                            case_index,
                        });
                    };
                    let call_params = DeliveryStageCallParams {
                        identifier: member_id,
                        port_params,
                    };
                    let error =
                        match call_delivery_stage(deps.call_deps, call_params, runtime_payload)
                            .await
                        {
                            Ok(_) => {
                                return Err(DeliveryStageContractError::RefusedFormCallSucceeded {
                                    case_index,
                                });
                            }
                            Err(err) => err,
                        };
                    if error.disposition() != DeliveryStageDisposition::ValueRefusal {
                        return Err(DeliveryStageContractError::UnexpectedErrorDisposition {
                            section: DeliveryStageContractSection::RefusedForm,
                            case_index,
                            expected_disposition: DeliveryStageDisposition::ValueRefusal,
                            error: Box::new(error),
                        });
                    }
                    if case.expect_entitlement_scope_grant_refusal
                        && error.refusal_kind()
                            != Some(DeliveryStageRefusalKind::EntitlementScopeGrant)
                    {
                        return Err(DeliveryStageContractError::UnexpectedRefusalDetail {
                            section: DeliveryStageContractSection::RefusedForm,
                            case_index,
                            error: Box::new(error),
                        });
                    }
                    let debug_text = format!("{error:?}");
                    let display_text = format!("{error}");
                    if text_contains_secret_leak(&debug_text, &snapshot.secret_leak_needles)
                        || text_contains_secret_leak(&display_text, &snapshot.secret_leak_needles)
                    {
                        return Err(DeliveryStageContractError::ErrorDiagnosticSecretLeak {
                            section: DeliveryStageContractSection::RefusedForm,
                            case_index,
                        });
                    }
                    if !verify_recovered_inputs(&snapshot, error.into_unconsumed_inputs()) {
                        return Err(DeliveryStageContractError::SingleUseRecoveryMismatch {
                            section: DeliveryStageContractSection::RefusedForm,
                            case_index,
                        });
                    }
                    if !snapshot.digests.is_empty() {
                        checked_inc(&mut single_use_recoveries_verified);
                    }
                    if case.expect_entitlement_scope_grant_refusal {
                        saw_runtime_entitlement_grant_refusal = true;
                    }
                    checked_inc(&mut refused_form_cases_verified);
                    checked_inc(&mut runtime_refused_form_cases_verified);
                }
            }
        }

        if params
            .declaration
            .accepted_input_slots()
            .contains_key(&DeliveryStageOperationKind::AssetScopeGrant)
            && !saw_runtime_entitlement_grant_refusal
        {
            return Err(DeliveryStageContractError::MissingEntitlementScopeGrantRefusalCoverage);
        }

        let mut value_refusal_cases_verified: usize = 0;

        for (case_index, case) in payload.value_refusal_cases.into_iter().enumerate() {
            if !port_params_align_with_plan_and_declaration(
                params.declaration,
                &case.plan_params,
                &case.port_params,
            ) {
                return Err(DeliveryStageContractError::PortPlanParamsMismatch {
                    section: DeliveryStageContractSection::ValueRefusal,
                    case_index,
                });
            }
            let DeliveryStageInvocationEnvelope::Fresh(ref fresh_input) = case.payload.envelope
            else {
                return Err(DeliveryStageContractError::PortPlanParamsMismatch {
                    section: DeliveryStageContractSection::ValueRefusal,
                    case_index,
                });
            };
            let input_forms = extract_delivery_stage_input_forms(fresh_input);
            if let Err(refusal) =
                admit_delivery_stage_composition(params.declaration, case.plan_params, input_forms)
            {
                return Err(DeliveryStageContractError::ValueRefusalAcceptanceRefused {
                    case_index,
                    refusal: Box::new(refusal),
                });
            }
            let Some(snapshot) = snapshot_fresh_single_use_inputs(fresh_input) else {
                return Err(DeliveryStageContractError::SingleUseRecoveryMismatch {
                    section: DeliveryStageContractSection::ValueRefusal,
                    case_index,
                });
            };
            let call_params = DeliveryStageCallParams {
                identifier: member_id,
                port_params: case.port_params,
            };
            let error = match call_delivery_stage(deps.call_deps, call_params, case.payload).await {
                Ok(_) => {
                    return Err(DeliveryStageContractError::ValueRefusalCallSucceeded {
                        case_index,
                    });
                }
                Err(err) => err,
            };
            if error.disposition() != DeliveryStageDisposition::ValueRefusal {
                return Err(DeliveryStageContractError::UnexpectedErrorDisposition {
                    section: DeliveryStageContractSection::ValueRefusal,
                    case_index,
                    expected_disposition: DeliveryStageDisposition::ValueRefusal,
                    error: Box::new(error),
                });
            }
            let debug_text = format!("{error:?}");
            let display_text = format!("{error}");
            if text_contains_secret_leak(&debug_text, &snapshot.secret_leak_needles)
                || text_contains_secret_leak(&display_text, &snapshot.secret_leak_needles)
            {
                return Err(DeliveryStageContractError::ErrorDiagnosticSecretLeak {
                    section: DeliveryStageContractSection::ValueRefusal,
                    case_index,
                });
            }
            if !verify_recovered_inputs(&snapshot, error.into_unconsumed_inputs()) {
                return Err(DeliveryStageContractError::SingleUseRecoveryMismatch {
                    section: DeliveryStageContractSection::ValueRefusal,
                    case_index,
                });
            }
            if !snapshot.digests.is_empty() {
                checked_inc(&mut single_use_recoveries_verified);
            }
            checked_inc(&mut value_refusal_cases_verified);
        }

        Ok(DeliveryStageConsumerContractSuccessReturn {
            accepted_cases_verified: accepted_summary.cases_verified,
            bound_admitted_cases_verified,
            refused_form_cases_verified,
            runtime_refused_form_cases_verified,
            value_refusal_cases_verified,
            single_use_recoveries_verified,
            verified_forms,
            verified_operations,
        })
    })
}
