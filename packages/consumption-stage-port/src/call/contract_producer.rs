//! Reusable `test-support` producer-contract runner ([`run_consumption_stage_producer_contract`]) exercising `IConsumptionStagePort` members strictly through [`super::call_consumption_stage`] and [`crate::acceptance::admit_consumption_stage_composition`].

use std::collections::BTreeSet;

use crate::acceptance::admit_consumption_stage_composition;
use crate::declaration::{ConsumptionOperationKind, ConsumptionStageOutput};

use super::contract_forms::{
    collect_input_secret_canaries, diagnostic_text_leaks_any_secret,
    extract_consumption_stage_input_forms, extract_output_secret_canaries,
};
use super::contract_producer_checks::{
    CapturedCaseExpectation, capture_expectation, verify_authorize_output, verify_decrypt_output,
    verify_zeroization_output,
};
use super::dispatch::call_consumption_stage;
use super::interface::ConsumptionStageCallParams;
use super::interface_contract::{
    ConsumptionStageConformanceDefect, ConsumptionStageContractCheck, ConsumptionStageContractDeps,
    ConsumptionStageContractError, ConsumptionStageProducerContractFuture,
    ConsumptionStageProducerContractParams, ConsumptionStageProducerContractPayload,
    ConsumptionStageProducerContractReturn, ConsumptionStageProducerContractSuccessReturn,
};

/// Reusable `test-support` producer-contract runner verifying operation coverage, acceptance admission, output-form conformance against owning receipt decoders, and secret-free diagnostics (`EC-03`..`EC-08`, `CR-01`, `CR-04`, `CR-07`, `CR-08`, `XA-06`, `XA-10`).
///
/// # Examples
///
/// ```
/// // Covers: EC-03@v3, BRANCH-PRODUCER-CONTRACT-EMPTY-OR-INCOMPLETE-COVERAGE
/// // Contract: run_consumption_stage_producer_contract refuses an empty case list with ConsumptionStageContractError::EmptyContractCases.
/// // Arrange: default empty call deps, default member declaration, ReadPath params, and an empty producer contract payload.
/// // Act: poll run_consumption_stage_producer_contract once with Waker::noop().
/// // Assert: resolves immediately to Err(ConsumptionStageContractError::EmptyContractCases).
/// use std::future::Future;
/// use std::task::{Context, Poll, Waker};
///
/// use consumption_stage_port::call::{
///     ConsumptionStageCallDepsOverrides, ConsumptionStageContractDepsOverrides,
///     ConsumptionStageContractError, ConsumptionStageProducerContractFn,
///     ConsumptionStageProducerContractPayloadOverrides, build_consumption_stage_call_deps,
///     build_consumption_stage_contract_deps, build_consumption_stage_producer_contract_params,
///     build_consumption_stage_producer_contract_payload, run_consumption_stage_producer_contract,
/// };
/// use consumption_stage_port::declaration::build_consumption_stage_member_declaration;
///
/// // Arrange
/// let runner_fn: ConsumptionStageProducerContractFn = run_consumption_stage_producer_contract;
/// let call_deps = build_consumption_stage_call_deps(ConsumptionStageCallDepsOverrides::default());
/// let declaration = build_consumption_stage_member_declaration(Default::default());
/// let deps = build_consumption_stage_contract_deps(
///     &call_deps,
///     &declaration,
///     ConsumptionStageContractDepsOverrides::default(),
/// );
/// let params = build_consumption_stage_producer_contract_params(Default::default());
/// let payload = build_consumption_stage_producer_contract_payload(
///     ConsumptionStageProducerContractPayloadOverrides {
///         cases: Some(Vec::new()),
///     },
/// );
/// let mut cx = Context::from_waker(Waker::noop());
///
/// // Act
/// let Poll::Ready(result) = runner_fn(&deps, params, payload).as_mut().poll(&mut cx) else {
///     panic!("empty case refusal resolves immediately");
/// };
///
/// // Assert
/// assert_eq!(result, Err(ConsumptionStageContractError::EmptyContractCases));
/// ```
pub fn run_consumption_stage_producer_contract<'a>(
    deps: &'a ConsumptionStageContractDeps<'a>,
    params: ConsumptionStageProducerContractParams,
    payload: ConsumptionStageProducerContractPayload,
) -> ConsumptionStageProducerContractFuture<'a> {
    Box::pin(async move { execute_producer_contract(deps, params, payload).await })
}

async fn execute_producer_contract(
    deps: &ConsumptionStageContractDeps<'_>,
    params: ConsumptionStageProducerContractParams,
    payload: ConsumptionStageProducerContractPayload,
) -> ConsumptionStageProducerContractReturn {
    if payload.cases.is_empty() {
        return Err(ConsumptionStageContractError::EmptyContractCases);
    }
    let covered_operations: BTreeSet<ConsumptionOperationKind> = payload
        .cases
        .iter()
        .map(|case| case.plan_params.operation())
        .collect();
    if let Some(&missing_operation) = deps
        .declaration
        .accepted_operations()
        .difference(&covered_operations)
        .next()
    {
        return Err(
            ConsumptionStageContractError::MissingAcceptedOperationCoverage { missing_operation },
        );
    }
    if !deps.call_deps.members.contains_key(&params.identifier)
        || params.identifier != deps.declaration.identifier()
    {
        return Err(
            ConsumptionStageContractError::UnselectedContractIdentifier {
                identifier: params.identifier,
            },
        );
    }

    let mut cases_verified = 0_usize;
    let mut verified_operations = BTreeSet::new();

    for (case_index, case) in payload.cases.into_iter().enumerate() {
        let input_forms = extract_consumption_stage_input_forms(&case.payload.input);
        let expected_output_form =
            admit_consumption_stage_composition(deps.declaration, &case.plan_params, &input_forms)
                .map_err(|refusal| {
                    ConsumptionStageContractError::ProducerInputRejectedByAcceptance {
                        case_index,
                        refusal,
                    }
                })?;

        let expected_operation = case.plan_params.operation();
        let Some(expectation) = capture_expectation(
            &case.payload.input,
            case.plan_params.max_batch_size(),
            expected_output_form,
        ) else {
            return Err(
                ConsumptionStageContractError::ProducerOutputOperationMismatch {
                    case_index,
                    expected_operation,
                },
            );
        };

        let mut secret_canaries = collect_input_secret_canaries(&case.payload.input);

        let output = call_consumption_stage(
            deps.call_deps,
            ConsumptionStageCallParams {
                identifier: params.identifier,
                plan_params: case.plan_params,
            },
            case.payload,
        )
        .await
        .map_err(|error| ConsumptionStageContractError::ProducerCallFailed {
            case_index,
            disposition: error.disposition(),
            refusal_detail: error.refusal_detail().cloned(),
            has_member_source: error.has_member_source(),
        })?;

        match (&output, expectation) {
            (
                ConsumptionStageOutput::AttemptAuthorization(auth_out),
                CapturedCaseExpectation::AuthorizeAttempt(expected),
            ) => {
                verify_authorize_output(case_index, auth_out, &expected)?;
            }
            (
                ConsumptionStageOutput::DecryptedPieceGroup(decrypt_out),
                CapturedCaseExpectation::UnwrapAndDecrypt(expected),
            ) => {
                verify_decrypt_output(case_index, decrypt_out, &expected)?;
            }
            (
                ConsumptionStageOutput::IntervalZeroization(zero_out),
                CapturedCaseExpectation::IntervalZeroization(expected),
            ) => {
                verify_zeroization_output(case_index, zero_out, &expected)?;
            }
            (
                ConsumptionStageOutput::AttemptAuthorization(_),
                CapturedCaseExpectation::UnwrapAndDecrypt(_)
                | CapturedCaseExpectation::IntervalZeroization(_),
            )
            | (
                ConsumptionStageOutput::DecryptedPieceGroup(_),
                CapturedCaseExpectation::AuthorizeAttempt(_)
                | CapturedCaseExpectation::IntervalZeroization(_),
            )
            | (
                ConsumptionStageOutput::IntervalZeroization(_),
                CapturedCaseExpectation::AuthorizeAttempt(_)
                | CapturedCaseExpectation::UnwrapAndDecrypt(_),
            ) => {
                return Err(
                    ConsumptionStageContractError::ProducerOutputOperationMismatch {
                        case_index,
                        expected_operation,
                    },
                );
            }
        }

        let outer_debug = format!("{output:?}");
        let inner_debug = match &output {
            ConsumptionStageOutput::AttemptAuthorization(inner) => format!("{inner:?}"),
            ConsumptionStageOutput::DecryptedPieceGroup(inner) => format!("{inner:?}"),
            ConsumptionStageOutput::IntervalZeroization(inner) => format!("{inner:?}"),
        };
        extract_output_secret_canaries(output, &mut secret_canaries);
        if diagnostic_text_leaks_any_secret(&outer_debug, &secret_canaries)
            || diagnostic_text_leaks_any_secret(&inner_debug, &secret_canaries)
        {
            return Err(
                ConsumptionStageContractError::ProducerOutputConformanceViolation {
                    case_index,
                    check: ConsumptionStageContractCheck::ProducerSecretFreeDiagnostics,
                    defect: ConsumptionStageConformanceDefect::SecretMaterialLeakedInDiagnostics,
                },
            );
        }

        verified_operations.insert(expected_operation);
        if let Some(next) = cases_verified.checked_add(1_usize) {
            cases_verified = next;
        }
    }

    Ok(ConsumptionStageProducerContractSuccessReturn {
        cases_verified,
        verified_operations,
    })
}
