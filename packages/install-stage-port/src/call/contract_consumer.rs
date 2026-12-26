//! Reusable `test-support` consumer-contract runner [`run_install_stage_consumer_contract`] for [`super`].

use crate::error::InstallStageDisposition;

use super::dispatch::call_install_stage;
use super::interface::{InstallStageCallDeps, InstallStageCallParams};
use super::interface_contract::{
    InstallStageConsumerContractParams, InstallStageConsumerContractPayload,
    InstallStageContractFuture, InstallStageContractReport, InstallStageContractViolation,
};

/// Reusable `test-support` consumer-contract runner proving accepted inputs (including at-bound values) succeed and unaccepted descriptors, wrapper mismatches, and out-of-bound runtime payloads fail with `ValueRefusal`, matching refusal detail or opaque member source, and constant-time-equal recovered single-use inputs (`SI-01`..`SI-20`, `IC-01`..`IC-08`).
///
/// # Examples
///
/// ```
/// // Covers: IC-05@v3, BRANCH-CONSUMER-CONTRACT-EMPTY-REFUSAL-CASES
/// // Contract: run_install_stage_consumer_contract fails closed with EmptyRefusalCases when refusal_cases is empty.
/// // Arrange: default member declaration, a minimal IInstallStagePort, built call deps, and a consumer payload with empty refusal_cases.
/// // Act: poll run_install_stage_consumer_contract.
/// // Assert: resolves to Err(InstallStageContractViolation::EmptyRefusalCases).
/// use std::pin::Pin;
/// use std::task::{Context, Poll, Waker};
/// use install_stage_port::call::{
///     InstallStageCallDepsOverrides, InstallStageConsumerContractPayloadOverrides,
///     InstallStageContractViolation, build_install_stage_call_deps,
///     build_install_stage_consumer_contract_params,
///     build_install_stage_consumer_contract_payload, run_install_stage_consumer_contract,
/// };
/// use install_stage_port::declaration::build_install_stage_member_declaration;
/// use install_stage_port::port::{
///     IInstallStagePort, InstallStageCallFuture, InstallStagePortParams, InstallStagePortPayload,
///     build_install_stage_output,
/// };
///
/// struct ExamplePort;
/// impl IInstallStagePort for ExamplePort {
///     fn invoke<'a>(
///         &'a self,
///         _params: InstallStagePortParams,
///         _payload: InstallStagePortPayload,
///     ) -> InstallStageCallFuture<'a> {
///         Box::pin(std::future::ready(Ok(build_install_stage_output(
///             Default::default(),
///         ))))
///     }
/// }
///
/// // Arrange
/// let declaration = build_install_stage_member_declaration(Default::default());
/// let port = ExamplePort;
/// let deps = build_install_stage_call_deps(
///     &declaration,
///     &port,
///     InstallStageCallDepsOverrides::default(),
/// );
/// let params = build_install_stage_consumer_contract_params(Default::default());
/// let payload = build_install_stage_consumer_contract_payload(
///     InstallStageConsumerContractPayloadOverrides {
///         accepted_cases: None,
///         refusal_cases: Some(Vec::new()),
///     },
/// );
/// let waker = Waker::noop();
/// let mut cx = Context::from_waker(waker);
///
/// // Act
/// let mut fut = run_install_stage_consumer_contract(&deps, params, payload);
/// let polled = Pin::as_mut(&mut fut).poll(&mut cx);
///
/// // Assert
/// assert_eq!(
///     polled,
///     Poll::Ready(Err(InstallStageContractViolation::EmptyRefusalCases))
/// );
/// ```
pub fn run_install_stage_consumer_contract<'a>(
    deps: &'a InstallStageCallDeps<'a>,
    params: InstallStageConsumerContractParams,
    payload: InstallStageConsumerContractPayload,
) -> InstallStageContractFuture<'a> {
    Box::pin(async move {
        if payload.accepted_cases.is_empty() {
            return Err(InstallStageContractViolation::EmptyAcceptedCases);
        }
        if payload.refusal_cases.is_empty() {
            return Err(InstallStageContractViolation::EmptyRefusalCases);
        }
        let accepted_cases_verified = payload.accepted_cases.len();
        for (case_index, case) in payload.accepted_cases.into_iter().enumerate() {
            let operation = case.acceptance_plan_params.stage_params.operation();
            let call_params = InstallStageCallParams {
                identifier: params.identifier,
                acceptance_plan_params: case.acceptance_plan_params,
            };
            if let Err(error) = call_install_stage(deps, call_params, case.payload).await {
                return Err(InstallStageContractViolation::AcceptedInvocationFailed {
                    case_index,
                    operation,
                    disposition: error.disposition(),
                    refusal_detail: error.refusal_detail().cloned(),
                });
            }
        }
        let refusal_cases_verified = payload.refusal_cases.len();
        for (case_index, case) in payload.refusal_cases.into_iter().enumerate() {
            let operation = case.acceptance_plan_params.stage_params.operation();
            let call_params = InstallStageCallParams {
                identifier: case.identifier,
                acceptance_plan_params: case.acceptance_plan_params,
            };
            match call_install_stage(deps, call_params, case.payload).await {
                Ok(_output) => {
                    return Err(InstallStageContractViolation::RefusalCaseSucceeded {
                        case_index,
                        operation,
                    });
                }
                Err(error) => {
                    if error.disposition() != InstallStageDisposition::ValueRefusal {
                        return Err(
                            InstallStageContractViolation::UnexpectedRefusalDisposition {
                                case_index,
                                actual_disposition: error.disposition(),
                            },
                        );
                    }
                    let actual_detail = error.refusal_detail().cloned();
                    if actual_detail != case.expected_refusal_detail
                        || (case.expected_refusal_detail.is_none()
                            && error.member_source().is_none())
                    {
                        return Err(InstallStageContractViolation::RefusalDetailDivergence {
                            case_index,
                            expected_detail: case.expected_refusal_detail,
                            actual_detail,
                        });
                    }
                    let actual_inputs = error.into_unconsumed_inputs();
                    if actual_inputs != case.expected_unconsumed_inputs {
                        return Err(
                            InstallStageContractViolation::UnconsumedInputsRecoveryDivergence {
                                case_index,
                                expected_forms: case.expected_unconsumed_inputs.form_descriptors(),
                                actual_forms: actual_inputs.form_descriptors(),
                            },
                        );
                    }
                }
            }
        }
        Ok(InstallStageContractReport {
            accepted_cases_verified,
            refusal_cases_verified,
        })
    })
}
