//! Reusable `#[cfg(any(test, feature = "test-support"))]` consumer-contract test runner [`run_publish_stage_consumer_contract`] verifying all five mandatory acceptance and `ValueRefusal` single-use recovery suites (`PC-01` to `PC-03`, `CR-05`, `LC-03`, `LI-01`, `FF-09`, `R10`).

use crate::error::{
    PublishStageDisposition, PublishStageSingleUseInput, PublishStageSingleUseInputForm,
};

use super::interface::PublishStageCallParams;
use super::interface_contract::{
    PublishStageConsumerContractCaseKind, PublishStageConsumerContractDeps,
    PublishStageConsumerContractErrorReturn, PublishStageConsumerContractFuture,
    PublishStageConsumerContractParams, PublishStageConsumerContractPayload,
    PublishStageConsumerContractSuccessReturn, PublishStageConsumerRefusalCase,
    PublishStageProducerContractCase,
};

async fn run_accepted_section(
    deps: &PublishStageConsumerContractDeps<'_>,
    params: PublishStageConsumerContractParams,
    section: PublishStageConsumerContractCaseKind,
    cases: Vec<PublishStageProducerContractCase>,
) -> Result<usize, PublishStageConsumerContractErrorReturn> {
    let count = cases.len();
    for (case_index, case) in cases.into_iter().enumerate() {
        let call_params = PublishStageCallParams {
            identifier: params.identifier,
            plan_params: case.plan_params,
            input_forms: case.input_forms,
        };
        let output = (deps.call_publish_stage)(deps.call_deps, call_params, case.payload)
            .await
            .map_err(
                |error| PublishStageConsumerContractErrorReturn::AcceptedCaseFailed {
                    section,
                    case_index,
                    operation: error.operation(),
                    disposition: error.disposition(),
                    refusal_detail: error.refusal_detail().cloned(),
                    has_member_source: error.has_member_source(),
                },
            )?;
        let expected_operation = case.plan_params.operation();
        let actual_operation = output.operation();
        if actual_operation != expected_operation {
            return Err(
                PublishStageConsumerContractErrorReturn::AcceptedCaseOutputOperationMismatch {
                    section,
                    case_index,
                    expected_operation,
                    actual_operation,
                },
            );
        }
    }
    Ok(count)
}

async fn run_refusal_section(
    deps: &PublishStageConsumerContractDeps<'_>,
    params: PublishStageConsumerContractParams,
    section: PublishStageConsumerContractCaseKind,
    cases: Vec<PublishStageConsumerRefusalCase>,
) -> Result<usize, PublishStageConsumerContractErrorReturn> {
    let count = cases.len();
    for (case_index, case) in cases.into_iter().enumerate() {
        let expected_forms = case.payload.unconsumed_single_use_input_forms();
        let call_params = PublishStageCallParams {
            identifier: params.identifier,
            plan_params: case.plan_params,
            input_forms: case.input_forms,
        };
        let error = match (deps.call_publish_stage)(deps.call_deps, call_params, case.payload).await
        {
            Ok(output) => {
                return Err(
                    PublishStageConsumerContractErrorReturn::ExpectedRefusalSucceeded {
                        section,
                        case_index,
                        actual_operation: output.operation(),
                    },
                );
            }
            Err(error) => error,
        };
        let actual_disposition = error.disposition();
        if actual_disposition != PublishStageDisposition::ValueRefusal {
            return Err(
                PublishStageConsumerContractErrorReturn::UnexpectedRefusalDisposition {
                    section,
                    case_index,
                    actual_disposition,
                },
            );
        }
        let actual_forms = error.unconsumed_single_use_input_forms();
        if actual_forms != expected_forms {
            return Err(
                PublishStageConsumerContractErrorReturn::UnconsumedSingleUseFormsMismatch {
                    section,
                    case_index,
                    expected_forms,
                    actual_forms,
                },
            );
        }
        if let Some(expected_inputs) = case.expected_recovered_single_use_inputs {
            let expected_override_forms: Vec<PublishStageSingleUseInputForm> = expected_inputs
                .iter()
                .map(PublishStageSingleUseInput::input_form)
                .collect();
            if actual_forms != expected_override_forms {
                return Err(
                    PublishStageConsumerContractErrorReturn::UnconsumedSingleUseFormsMismatch {
                        section,
                        case_index,
                        expected_forms: expected_override_forms,
                        actual_forms,
                    },
                );
            }
            let recovered = error.into_unconsumed_single_use_inputs();
            for (slot_index, (expected_item, actual_item)) in
                expected_inputs.iter().zip(recovered.iter()).enumerate()
            {
                if expected_item != actual_item {
                    return Err(
                        PublishStageConsumerContractErrorReturn::UnconsumedSingleUseContentMismatch {
                            section,
                            case_index,
                            slot_index,
                            expected_form: expected_item.input_form(),
                        },
                    );
                }
            }
        }
    }
    Ok(count)
}

/// Reusable `test-support` consumer-contract runner verifying accepted forms, unaccepted forms, at-declared-bound cases, outside-declared-bound refusals, and malformed-encoding `ValueRefusal` with exact single-use move recovery (`PC-01` to `PC-03`, `CR-05`, `LC-03`, `LI-01`, `FF-09`, `R10`).
///
/// # Examples
///
/// ```
/// // Covers: PC-01@v3, PC-02@v3, PC-03@v3, CR-05@v3, LC-03@v3, LI-01@v3, FF-09@v3, R10@v3, BRANCH-CONSUMER-CONTRACT-EMPTY-SECTION, BRANCH-CONSUMER-CONTRACT-MEMBER-NOT-REGISTERED
/// // Contract: run_publish_stage_consumer_contract refuses an empty section in PublishStageConsumerContractCaseKind::ALL order and refuses an unregistered member identifier.
/// // Arrange: an empty PublishStageCallDeps, consumer contract deps, a payload with empty accepted_cases, and a full five-section payload.
/// // Act: poll run_publish_stage_consumer_contract on both payloads.
/// // Assert: empty accepted_cases fails with EmptyCaseSection { AcceptedForm }; full payload against empty deps fails with MemberNotRegistered { ExplicitPublisher }.
/// # #[cfg(feature = "test-support")]
/// # fn run() {
/// use std::future::Future;
/// use std::task::{Context, Poll, Waker};
///
/// use publish_stage_port::call::{
///     PublishStageCallDepsOverrides, PublishStageConsumerContractCaseKind,
///     PublishStageConsumerContractDepsOverrides, PublishStageConsumerContractErrorReturn,
///     PublishStageConsumerContractParamsOverrides, PublishStageConsumerContractPayloadOverrides,
///     build_publish_stage_call_deps, build_publish_stage_consumer_contract_deps,
///     build_publish_stage_consumer_contract_params, build_publish_stage_consumer_contract_payload,
///     run_publish_stage_consumer_contract,
/// };
/// use publish_stage_port::declaration::PublishStageIdentifier;
///
/// // Arrange
/// let call_deps = build_publish_stage_call_deps(PublishStageCallDepsOverrides::default());
/// let deps = build_publish_stage_consumer_contract_deps(
///     &call_deps,
///     PublishStageConsumerContractDepsOverrides::default(),
/// );
/// let params = build_publish_stage_consumer_contract_params(
///     PublishStageConsumerContractParamsOverrides::default(),
/// );
/// let empty_section_payload = build_publish_stage_consumer_contract_payload(
///     PublishStageConsumerContractPayloadOverrides {
///         accepted_cases: Some(Vec::new()),
///         ..Default::default()
///     },
/// );
/// let full_payload = build_publish_stage_consumer_contract_payload(
///     PublishStageConsumerContractPayloadOverrides::default(),
/// );
/// let mut cx = Context::from_waker(Waker::noop());
///
/// // Act
/// let mut empty_fut = run_publish_stage_consumer_contract(&deps, params, empty_section_payload);
/// let empty_res = match empty_fut.as_mut().poll(&mut cx) {
///     Poll::Ready(res) => res,
///     Poll::Pending => panic!("empty section refusal resolves immediately"),
/// };
/// let mut missing_fut = run_publish_stage_consumer_contract(&deps, params, full_payload);
/// let missing_res = match missing_fut.as_mut().poll(&mut cx) {
///     Poll::Ready(res) => res,
///     Poll::Pending => panic!("missing member refusal resolves immediately"),
/// };
///
/// // Assert
/// assert_eq!(
///     empty_res,
///     Err(PublishStageConsumerContractErrorReturn::EmptyCaseSection {
///         section: PublishStageConsumerContractCaseKind::AcceptedForm,
///     })
/// );
/// assert_eq!(
///     missing_res,
///     Err(PublishStageConsumerContractErrorReturn::MemberNotRegistered {
///         identifier: PublishStageIdentifier::ExplicitPublisher,
///     })
/// );
/// # }
/// # #[cfg(feature = "test-support")]
/// # run();
/// ```
pub fn run_publish_stage_consumer_contract<'a>(
    deps: &'a PublishStageConsumerContractDeps<'a>,
    params: PublishStageConsumerContractParams,
    payload: PublishStageConsumerContractPayload,
) -> PublishStageConsumerContractFuture<'a> {
    Box::pin(async move {
        for section in PublishStageConsumerContractCaseKind::ALL {
            let is_empty = match section {
                PublishStageConsumerContractCaseKind::AcceptedForm => {
                    payload.accepted_cases.is_empty()
                }
                PublishStageConsumerContractCaseKind::UnacceptedForm => {
                    payload.unaccepted_form_cases.is_empty()
                }
                PublishStageConsumerContractCaseKind::AtDeclaredBound => {
                    payload.at_bound_cases.is_empty()
                }
                PublishStageConsumerContractCaseKind::OutsideDeclaredBound => {
                    payload.outside_bound_cases.is_empty()
                }
                PublishStageConsumerContractCaseKind::MalformedEncoding => {
                    payload.malformed_encoding_cases.is_empty()
                }
            };
            if is_empty {
                return Err(PublishStageConsumerContractErrorReturn::EmptyCaseSection { section });
            }
        }
        if !deps.call_deps.members.contains_key(&params.identifier) {
            return Err(
                PublishStageConsumerContractErrorReturn::MemberNotRegistered {
                    identifier: params.identifier,
                },
            );
        }

        let verified_accepted_count = run_accepted_section(
            deps,
            params,
            PublishStageConsumerContractCaseKind::AcceptedForm,
            payload.accepted_cases,
        )
        .await?;
        let verified_unaccepted_refusal_count = run_refusal_section(
            deps,
            params,
            PublishStageConsumerContractCaseKind::UnacceptedForm,
            payload.unaccepted_form_cases,
        )
        .await?;
        let verified_at_bound_count = run_accepted_section(
            deps,
            params,
            PublishStageConsumerContractCaseKind::AtDeclaredBound,
            payload.at_bound_cases,
        )
        .await?;
        let verified_outside_bound_refusal_count = run_refusal_section(
            deps,
            params,
            PublishStageConsumerContractCaseKind::OutsideDeclaredBound,
            payload.outside_bound_cases,
        )
        .await?;
        let verified_malformed_refusal_count = run_refusal_section(
            deps,
            params,
            PublishStageConsumerContractCaseKind::MalformedEncoding,
            payload.malformed_encoding_cases,
        )
        .await?;

        Ok(PublishStageConsumerContractSuccessReturn {
            verified_accepted_count,
            verified_unaccepted_refusal_count,
            verified_at_bound_count,
            verified_outside_bound_refusal_count,
            verified_malformed_refusal_count,
        })
    })
}
