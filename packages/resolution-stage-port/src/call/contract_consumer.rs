//! Reusable `test-support` consumer-contract test runner for `resolution-stage-port` concretes.

use crate::acceptance::{ResolutionStageAcceptanceParams, admit_resolution_stage_composition};
use crate::declaration::{
    MAX_GRANT_REQUEST_BATCH_SIZE, ResolutionOperatingMode, ResolutionStageCallParams,
    ResolutionStageOperationKind, ResolutionStagePortParams,
};
use crate::error::ResolutionStageDisposition;
use crate::port::IResolutionStagePort;

use super::call_resolution_stage;
use super::contract_consumer_bounds::{
    AdmittedSample, ContractCounters, RefusalExpectation, check_out_of_bound_payloads,
    check_policy_out_of_bounds, verify_refusal_error,
};
use super::contract_consumer_probes::{
    check_envelope_and_resume_probes, check_unaccepted_and_isolation_probes,
};
use super::contract_helpers::{
    BoundProfile, build_aligned_fresh_payload, build_aligned_plan_parameters, checked_increment,
    contract_failure, expected_signed_intent_count_from_payload,
};
use super::contract_types::{is_expected_structural_skip, verify_output_invariants};
use super::interface::{
    ResolutionStageConsumerContractParams, ResolutionStageConsumerMalformedCase,
    ResolutionStageContractCheckKind, ResolutionStageContractFailure,
    ResolutionStageContractFuture, ResolutionStageContractReport,
};

async fn check_malformed_case(
    params: &ResolutionStageConsumerContractParams<'_>,
    case: ResolutionStageConsumerMalformedCase,
    counters: &mut ContractCounters,
) -> Result<(), ResolutionStageContractFailure> {
    let operating_mode = case.params.port_params.plan_parameters.operating_mode();
    let operation_kind = case.params.port_params.plan_parameters.operation_kind();
    let expected_intents = expected_signed_intent_count_from_payload(&case.payload);
    match admit_resolution_stage_composition(ResolutionStageAcceptanceParams {
        declaration: params.declaration,
        plan_parameters: &case.params.port_params.plan_parameters,
        input_form: case.params.port_params.accepted_input_form,
    }) {
        Ok(computed) if computed == case.params.port_params.expected_output_form => {}
        Ok(_) => {
            return Err(contract_failure(
                ResolutionStageContractCheckKind::MalformedPayloadValueRefusal,
                operating_mode,
                operation_kind,
                String::from("malformed case expected_output_form disagreed with acceptance"),
            ));
        }
        Err(refusal) => {
            return Err(contract_failure(
                ResolutionStageContractCheckKind::MalformedPayloadValueRefusal,
                operating_mode,
                operation_kind,
                format!("malformed case params failed acceptance: {refusal}"),
            ));
        }
    }
    match call_resolution_stage(params.deps, case.params, case.payload).await {
        Ok(_) => Err(contract_failure(
            ResolutionStageContractCheckKind::MalformedPayloadValueRefusal,
            operating_mode,
            operation_kind,
            String::from("malformed payload case unexpectedly succeeded"),
        )),
        Err(err) => {
            let max_count = usize::from(MAX_GRANT_REQUEST_BATCH_SIZE);
            let expected_recovered = if expected_intents <= max_count {
                expected_intents
            } else {
                0_usize
            };
            verify_refusal_error(
                err,
                RefusalExpectation {
                    check_kind: ResolutionStageContractCheckKind::MalformedPayloadValueRefusal,
                    operating_mode,
                    operation_kind,
                    expected_disposition: ResolutionStageDisposition::ValueRefusal,
                    expected_detail_kind: None,
                    expected_signed_intents: expected_recovered,
                },
            )?;
            checked_increment(&mut counters.checked_refusal_cases);
            if expected_recovered > 0_usize {
                checked_increment(&mut counters.checked_single_use_recovery_cases);
            }
            Ok(())
        }
    }
}

/// Runs the reusable `resolution-stage-port` consumer contract verifying declared lower/upper bounds, out-of-bound refusals, unaccepted-form and `SI-20` isolation refusals, envelope/`ResumeByKey` fencing and `ReplayedFailure` contracts, single-use move recovery, and optional malformed-payload `ValueRefusal` (`PR-03`, `PR-06` to `PR-12`, `LC-12`, `SI-13`, `SI-20`).
pub fn run_resolution_stage_consumer_contract<'a>(
    mut params: ResolutionStageConsumerContractParams<'a>,
) -> ResolutionStageContractFuture<'a> {
    Box::pin(async move {
        let Some(member_box) = params.deps.members.get(&params.member_id) else {
            return Err(contract_failure(
                ResolutionStageContractCheckKind::DeclaredBoundAdmission,
                ResolutionOperatingMode::DefaultHedged,
                ResolutionStageOperationKind::ResolvePackage,
                String::from("selected member_id is not registered in deps.members"),
            ));
        };
        let member: &dyn IResolutionStagePort = member_box.as_ref();
        let mut counters = ContractCounters {
            checked_accepted_forms: 0_usize,
            checked_refusal_cases: 0_usize,
            checked_resume_cases: 0_usize,
            checked_single_use_recovery_cases: 0_usize,
        };
        let mut outage_sample: Option<AdmittedSample> = None;
        let mut grant_sample: Option<AdmittedSample> = None;
        let mut health_sample: Option<AdmittedSample> = None;
        let mut non_reconcilable_sample: Option<AdmittedSample> = None;
        let mut reconcilable_sample: Option<AdmittedSample> = None;

        for &input_form in params.declaration.accepted_input_forms() {
            let operating_mode = input_form.required_operating_mode();
            let operation_kind = input_form.operation_kind();
            let lower_plan =
                build_aligned_plan_parameters(params.declaration, input_form, BoundProfile::Lower);
            let lower_output_form =
                match admit_resolution_stage_composition(ResolutionStageAcceptanceParams {
                    declaration: params.declaration,
                    plan_parameters: &lower_plan,
                    input_form,
                }) {
                    Ok(output_form) => output_form,
                    Err(refusal) if is_expected_structural_skip(&refusal) => continue,
                    Err(refusal) => {
                        return Err(contract_failure(
                            ResolutionStageContractCheckKind::DeclaredBoundAdmission,
                            operating_mode,
                            operation_kind,
                            format!("lower-bound acceptance failed: {refusal}"),
                        ));
                    }
                };
            let upper_plan =
                build_aligned_plan_parameters(params.declaration, input_form, BoundProfile::Upper);
            let upper_output_form =
                match admit_resolution_stage_composition(ResolutionStageAcceptanceParams {
                    declaration: params.declaration,
                    plan_parameters: &upper_plan,
                    input_form,
                }) {
                    Ok(output_form) => output_form,
                    Err(refusal) => {
                        return Err(contract_failure(
                            ResolutionStageContractCheckKind::DeclaredBoundAdmission,
                            operating_mode,
                            operation_kind,
                            format!("upper-bound acceptance failed: {refusal}"),
                        ));
                    }
                };
            for (plan, expected_output_form, bound_label) in [
                (lower_plan.clone(), lower_output_form, "lower"),
                (upper_plan, upper_output_form, "upper"),
            ] {
                let call_params = ResolutionStageCallParams {
                    member_id: params.member_id,
                    port_params: ResolutionStagePortParams {
                        plan_parameters: plan,
                        accepted_input_form: input_form,
                        expected_output_form,
                    },
                };
                match call_resolution_stage(
                    params.deps,
                    call_params,
                    build_aligned_fresh_payload(input_form),
                )
                .await
                {
                    Ok(output) => {
                        if let Err(detail) =
                            verify_output_invariants(operating_mode, expected_output_form, &output)
                        {
                            return Err(contract_failure(
                                ResolutionStageContractCheckKind::DeclaredBoundAdmission,
                                operating_mode,
                                operation_kind,
                                format!("{bound_label}-bound output violated invariants: {detail}"),
                            ));
                        }
                    }
                    Err(err) => {
                        return Err(contract_failure(
                            ResolutionStageContractCheckKind::DeclaredBoundAdmission,
                            operating_mode,
                            operation_kind,
                            format!(
                                "{bound_label}-bound call failed with disposition {}",
                                err.disposition().name()
                            ),
                        ));
                    }
                }
            }
            checked_increment(&mut counters.checked_accepted_forms);
            let make_sample = || AdmittedSample {
                input_form,
                output_form: lower_output_form,
                plan_parameters: lower_plan.clone(),
            };
            match operation_kind {
                ResolutionStageOperationKind::SynthesizeOutagePackument => {
                    if outage_sample.is_none() {
                        outage_sample = Some(make_sample());
                    }
                    if non_reconcilable_sample.is_none() {
                        non_reconcilable_sample = Some(make_sample());
                    }
                }
                ResolutionStageOperationKind::EnqueueGrantRequestBatch => {
                    if grant_sample.is_none() {
                        grant_sample = Some(make_sample());
                    }
                    if reconcilable_sample.is_none() {
                        reconcilable_sample = Some(make_sample());
                    }
                }
                ResolutionStageOperationKind::PrefetchSetMatch => {
                    if reconcilable_sample.is_none() {
                        reconcilable_sample = Some(make_sample());
                    }
                }
                ResolutionStageOperationKind::EvaluateIndependenceHealth => {
                    if health_sample.is_none() {
                        health_sample = Some(make_sample());
                    }
                    if non_reconcilable_sample.is_none() {
                        non_reconcilable_sample = Some(make_sample());
                    }
                }
                ResolutionStageOperationKind::ResolvePackage => {
                    if non_reconcilable_sample.is_none() {
                        non_reconcilable_sample = Some(make_sample());
                    }
                }
            }
        }

        if counters.checked_accepted_forms == 0_usize {
            return Err(contract_failure(
                ResolutionStageContractCheckKind::DeclaredBoundAdmission,
                ResolutionOperatingMode::DefaultHedged,
                ResolutionStageOperationKind::ResolvePackage,
                String::from("declaration admitted zero executable input forms"),
            ));
        }

        check_policy_out_of_bounds(&mut counters)?;
        check_out_of_bound_payloads(
            params.member_id,
            params.deps,
            outage_sample.as_ref(),
            grant_sample.as_ref(),
            health_sample.as_ref(),
            &mut counters,
        )
        .await?;
        check_unaccepted_and_isolation_probes(
            &params,
            member,
            grant_sample.as_ref(),
            &mut counters,
        )
        .await?;
        check_envelope_and_resume_probes(
            &params,
            member,
            non_reconcilable_sample.as_ref(),
            reconcilable_sample.as_ref(),
            &mut counters,
        )
        .await?;

        if let Some(malformed_case) = params.malformed_payload_case.take() {
            check_malformed_case(&params, malformed_case, &mut counters).await?;
        }

        Ok(ResolutionStageContractReport {
            member_id: params.member_id,
            checked_accepted_forms: counters.checked_accepted_forms,
            checked_refusal_cases: counters.checked_refusal_cases,
            checked_resume_cases: counters.checked_resume_cases,
            checked_single_use_recovery_cases: counters.checked_single_use_recovery_cases,
        })
    })
}
