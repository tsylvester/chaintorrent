//! Internal `#[cfg(any(test, feature = "test-support"))]` producer-contract runner implementation for [`super::run_identity_stage_producer_contract`].

use std::collections::BTreeSet;

use crate::acceptance::{IdentityStageAcceptanceParams, admit_identity_stage_composition};
use crate::declaration::{
    IdentityStageCallParams, IdentityStageInvocationEnvelope, IdentityStageOperationKind,
};

use super::call_identity_stage;
use super::contract_checks::{
    CallFailureContext, FreshInvariantSnapshot, classify_call_error,
    collect_secret_samples_from_fresh, verify_output_conformance,
};
use super::interface_contract::{
    IdentityStageContractCase, IdentityStageContractDeps, IdentityStageContractError,
    IdentityStageProducerContractFuture, IdentityStageProducerContractParams,
    IdentityStageProducerContractPayload, IdentityStageProducerContractSuccessReturn,
};

pub(super) fn validate_fresh_and_resume_coverage(
    accepted_operations: &BTreeSet<IdentityStageOperationKind>,
    fresh_cases: &[IdentityStageContractCase],
    resume_cases: &[IdentityStageContractCase],
) -> Result<(), IdentityStageContractError> {
    if fresh_cases.is_empty() {
        return Err(IdentityStageContractError::EmptyFreshCases);
    }
    let mut covered_operations = BTreeSet::new();
    for (case_index, case) in fresh_cases.iter().enumerate() {
        match &case.payload.envelope {
            IdentityStageInvocationEnvelope::Fresh(_) => {
                covered_operations.insert(case.plan_params.operation_kind());
            }
            IdentityStageInvocationEnvelope::ResumeByKey => {
                return Err(IdentityStageContractError::UnexpectedEnvelopeKind {
                    case_index,
                    expected_resume: false,
                });
            }
        }
    }
    for (case_index, case) in resume_cases.iter().enumerate() {
        match &case.payload.envelope {
            IdentityStageInvocationEnvelope::ResumeByKey => {}
            IdentityStageInvocationEnvelope::Fresh(_) => {
                return Err(IdentityStageContractError::UnexpectedEnvelopeKind {
                    case_index,
                    expected_resume: true,
                });
            }
        }
    }
    if let Some(&missing_operation) = accepted_operations.difference(&covered_operations).next() {
        return Err(
            IdentityStageContractError::MissingAcceptedOperationCoverage { missing_operation },
        );
    }
    Ok(())
}

pub(super) fn execute_producer_contract<'a>(
    deps: &'a IdentityStageContractDeps<'a>,
    params: IdentityStageProducerContractParams,
    payload: IdentityStageProducerContractPayload,
) -> IdentityStageProducerContractFuture<'a> {
    Box::pin(async move {
        validate_fresh_and_resume_coverage(
            deps.declaration.accepted_operations(),
            &payload.fresh_cases,
            &payload.resume_cases,
        )?;

        if params.identifier != deps.declaration.identifier()
            || !deps.call_deps.members.contains_key(&params.identifier)
        {
            return Err(IdentityStageContractError::UnselectedContractIdentifier {
                identifier: params.identifier,
            });
        }

        let mut fresh_cases_verified: usize = 0;
        let mut resume_cases_verified: usize = 0;
        let mut verified_operations = BTreeSet::new();

        for (case_index, case) in payload.fresh_cases.into_iter().enumerate() {
            let (expected_bundle, snapshot, secrets) = match &case.payload.envelope {
                IdentityStageInvocationEnvelope::Fresh(input) => {
                    let expected_bundle =
                        admit_identity_stage_composition(IdentityStageAcceptanceParams {
                            declaration: deps.declaration,
                            plan_params: &case.plan_params,
                            input_forms: input.input_form_bundle(),
                        })
                        .map_err(|refusal| {
                            IdentityStageContractError::ProducerInputRejectedByAcceptance {
                                case_index,
                                refusal,
                            }
                        })?;
                    let snapshot = FreshInvariantSnapshot::from_fresh(input);
                    let secrets = collect_secret_samples_from_fresh(input);
                    (expected_bundle, snapshot, secrets)
                }
                IdentityStageInvocationEnvelope::ResumeByKey => {
                    return Err(IdentityStageContractError::UnexpectedEnvelopeKind {
                        case_index,
                        expected_resume: false,
                    });
                }
            };

            let operation = case.plan_params.operation_kind();
            let call_params = IdentityStageCallParams {
                identifier: params.identifier,
                plan_params: case.plan_params.clone(),
            };
            let output = call_identity_stage(deps.call_deps, call_params, case.payload)
                .await
                .map_err(|err| {
                    classify_call_error(case_index, CallFailureContext::ProducerFresh, &err)
                })?;

            verify_output_conformance(
                case_index,
                &case.plan_params,
                Some(&expected_bundle),
                Some(&snapshot),
                &output,
                &secrets,
            )?;

            verified_operations.insert(operation);
            fresh_cases_verified = fresh_cases_verified.saturating_add(1);
        }

        for (case_index, case) in payload.resume_cases.into_iter().enumerate() {
            let call_params = IdentityStageCallParams {
                identifier: params.identifier,
                plan_params: case.plan_params.clone(),
            };
            let output = call_identity_stage(deps.call_deps, call_params, case.payload)
                .await
                .map_err(|err| classify_call_error(case_index, CallFailureContext::Resume, &err))?;

            verify_output_conformance(case_index, &case.plan_params, None, None, &output, &[])?;
            resume_cases_verified = resume_cases_verified.saturating_add(1);
        }

        Ok(IdentityStageProducerContractSuccessReturn {
            fresh_cases_verified,
            resume_cases_verified,
            verified_operations,
        })
    })
}
