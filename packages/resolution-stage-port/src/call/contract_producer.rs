//! Reusable `test-support` producer-contract test runner for `resolution-stage-port` concretes.

use boundary_wrappers::idempotency_primitives::FencingToken;

use crate::acceptance::{ResolutionStageAcceptanceParams, admit_resolution_stage_composition};
use crate::declaration::{
    ResolutionOperatingMode, ResolutionStageCallParams, ResolutionStageOperationKind,
    ResolutionStagePortParams,
};

use super::call_resolution_stage;
use super::contract_helpers::{
    BoundProfile, build_aligned_fresh_payload, build_aligned_plan_parameters,
    build_aligned_resume_payload, checked_increment, contract_failure,
};
use super::contract_types::{is_expected_structural_skip, verify_output_invariants};
use super::interface::{
    ResolutionStageContractCheckKind, ResolutionStageContractFuture, ResolutionStageContractReport,
    ResolutionStageProducerContractParams,
};

/// Runs the reusable `resolution-stage-port` producer contract over every composition-admitted accepted input form and reconcilable `ResumeByKey` case in `params.declaration` (`PR-03`, `PR-06` to `PR-12`, `LC-12`, `SI-13`, `SI-20`).
pub fn run_resolution_stage_producer_contract<'a>(
    params: ResolutionStageProducerContractParams<'a>,
) -> ResolutionStageContractFuture<'a> {
    Box::pin(async move {
        let mut checked_accepted_forms: usize = 0_usize;
        let mut checked_resume_cases: usize = 0_usize;

        for &input_form in params.declaration.accepted_input_forms() {
            let operating_mode = input_form.required_operating_mode();
            let operation_kind = input_form.operation_kind();
            let plan_parameters = build_aligned_plan_parameters(
                params.declaration,
                input_form,
                BoundProfile::Default,
            );
            let expected_output_form =
                match admit_resolution_stage_composition(ResolutionStageAcceptanceParams {
                    declaration: params.declaration,
                    plan_parameters: &plan_parameters,
                    input_form,
                }) {
                    Ok(output_form) => output_form,
                    Err(refusal) if is_expected_structural_skip(&refusal) => continue,
                    Err(refusal) => {
                        return Err(contract_failure(
                            ResolutionStageContractCheckKind::AcceptedFormEmission,
                            operating_mode,
                            operation_kind,
                            format!("declaration rejected by family acceptance: {refusal}"),
                        ));
                    }
                };

            let call_params = ResolutionStageCallParams {
                member_id: params.member_id,
                port_params: ResolutionStagePortParams {
                    plan_parameters,
                    accepted_input_form: input_form,
                    expected_output_form,
                },
            };
            let fresh_payload = build_aligned_fresh_payload(input_form);
            match call_resolution_stage(params.deps, call_params.clone(), fresh_payload).await {
                Ok(output) => {
                    if let Err(detail) =
                        verify_output_invariants(operating_mode, expected_output_form, &output)
                    {
                        return Err(contract_failure(
                            ResolutionStageContractCheckKind::AcceptedFormEmission,
                            operating_mode,
                            operation_kind,
                            detail,
                        ));
                    }
                    checked_increment(&mut checked_accepted_forms);
                }
                Err(err) => {
                    return Err(contract_failure(
                        ResolutionStageContractCheckKind::AcceptedFormEmission,
                        operating_mode,
                        operation_kind,
                        format!(
                            "fresh call failed with disposition {} and capability {}",
                            err.disposition().name(),
                            err.failed_capability().name()
                        ),
                    ));
                }
            }

            if operation_kind.requires_reconciliation_on_lease_lapse() {
                let active_token = FencingToken::initial();
                let resume_payload = build_aligned_resume_payload(
                    input_form,
                    Some(active_token),
                    active_token,
                    None,
                );
                match call_resolution_stage(params.deps, call_params, resume_payload).await {
                    Ok(output) => {
                        if let Err(detail) =
                            verify_output_invariants(operating_mode, expected_output_form, &output)
                        {
                            return Err(contract_failure(
                                ResolutionStageContractCheckKind::ResumeByKeyEmission,
                                operating_mode,
                                operation_kind,
                                detail,
                            ));
                        }
                        checked_increment(&mut checked_resume_cases);
                    }
                    Err(err) => {
                        return Err(contract_failure(
                            ResolutionStageContractCheckKind::ResumeByKeyEmission,
                            operating_mode,
                            operation_kind,
                            format!(
                                "resume_by_key call failed with disposition {} and capability {}",
                                err.disposition().name(),
                                err.failed_capability().name()
                            ),
                        ));
                    }
                }
            }
        }

        if checked_accepted_forms == 0_usize {
            return Err(contract_failure(
                ResolutionStageContractCheckKind::AcceptedFormEmission,
                ResolutionOperatingMode::DefaultHedged,
                ResolutionStageOperationKind::ResolvePackage,
                String::from("declaration admitted zero executable input forms"),
            ));
        }

        Ok(ResolutionStageContractReport {
            member_id: params.member_id,
            checked_accepted_forms,
            checked_refusal_cases: 0_usize,
            checked_resume_cases,
            checked_single_use_recovery_cases: 0_usize,
        })
    })
}
