//! Reusable `test-support` async consumer-contract runner for [`super`].

use boundary_wrappers::single_use_wrapper::{SingleUseFormDescriptor, SingleUseWrapper};
use subtle::ConstantTimeEq;

use crate::acceptance::ArtifactVerifierCompositionRefusal;
use crate::declaration::{ArtifactVerifierIdentifier, ArtifactVerifierInputSlot};
use crate::error::{
    ArtifactVerifierDisposition, ArtifactVerifierError, ArtifactVerifierRefusalDetail,
};
use crate::port::{ArtifactVerifierPortParams, ArtifactVerifierPortPayload};

use super::call_artifact_verifier;
use super::contract_runners::run_artifact_verifier_producer_contract;
use super::interface::{ArtifactVerifierCallParams, ArtifactVerifierCallPayload};
use super::interface_contract::{
    ArtifactVerifierConsumerCaseGroup, ArtifactVerifierConsumerContractDeps,
    ArtifactVerifierConsumerContractError, ArtifactVerifierConsumerContractFuture,
    ArtifactVerifierConsumerContractParams, ArtifactVerifierConsumerContractPayload,
    ArtifactVerifierConsumerContractSuccessReturn, ArtifactVerifierProducerContractDeps,
    ArtifactVerifierProducerContractError, ArtifactVerifierProducerContractParams,
    ArtifactVerifierProducerContractPayload, ArtifactVerifierValueRefusalContractCase,
};

struct ExpectedTicketSnapshot {
    form: SingleUseFormDescriptor,
    bytes: Vec<u8>,
}

pub(super) const fn checked_add_consumer_count(current: usize, delta: usize) -> Option<usize> {
    current.checked_add(delta)
}

fn snapshot_ticket(ticket: Option<&SingleUseWrapper>) -> Option<ExpectedTicketSnapshot> {
    ticket.map(|wrapper| ExpectedTicketSnapshot {
        form: wrapper.form_descriptor(),
        bytes: wrapper.expose_secret_bytes().to_vec(),
    })
}

struct TicketRecoveryMismatch {
    expected_ticket_form: Option<SingleUseFormDescriptor>,
    recovered_ticket_form: Option<SingleUseFormDescriptor>,
}

fn verify_recovered_ticket(
    expected: Option<ExpectedTicketSnapshot>,
    error: ArtifactVerifierError,
) -> Result<bool, TicketRecoveryMismatch> {
    let expected_ticket_form = expected.as_ref().map(|snap| snap.form);
    let split = error.split_unconsumed_single_use_ticket();
    let recovered_ticket_form = split
        .unconsumed_single_use_ticket
        .as_ref()
        .map(SingleUseWrapper::form_descriptor);
    match (expected, split.unconsumed_single_use_ticket) {
        (None, None) => Ok(false),
        (Some(snap), Some(recovered)) => {
            let form_matches = recovered.form_descriptor() == snap.form;
            let bytes_match: bool = snap
                .bytes
                .as_slice()
                .ct_eq(recovered.expose_secret_bytes())
                .into();
            if form_matches && bytes_match {
                Ok(true)
            } else {
                Err(TicketRecoveryMismatch {
                    expected_ticket_form,
                    recovered_ticket_form,
                })
            }
        }
        (Some(_), None) | (None, Some(_)) => Err(TicketRecoveryMismatch {
            expected_ticket_form,
            recovered_ticket_form,
        }),
    }
}

fn unaccepted_error_matches_expectation(
    verifier: ArtifactVerifierIdentifier,
    expected_slot: Option<ArtifactVerifierInputSlot>,
    error: &ArtifactVerifierError,
) -> bool {
    if error.disposition() != ArtifactVerifierDisposition::ValueRefusal {
        return false;
    }
    match expected_slot {
        Some(slot) => matches!(
            error.refusal_detail(),
            Some(ArtifactVerifierRefusalDetail::ReceiptFormRefusal {
                verifier: Some(actual_verifier),
                slot_form,
            }) if *actual_verifier == verifier && slot_form.slot() == slot
        ),
        None => {
            error.verifier() == Some(verifier)
                && error
                    .downcast_member_source_ref::<ArtifactVerifierCompositionRefusal>()
                    .is_some()
        }
    }
}

async fn run_value_refusal_group(
    deps: &ArtifactVerifierConsumerContractDeps,
    verifier: ArtifactVerifierIdentifier,
    group: ArtifactVerifierConsumerCaseGroup,
    cases: Vec<ArtifactVerifierValueRefusalContractCase>,
    recovered_tickets: &mut usize,
) -> Result<usize, Box<ArtifactVerifierConsumerContractError>> {
    let mut verified_count: usize = 0;
    for (case_index, case) in cases.into_iter().enumerate() {
        let expected_ticket = snapshot_ticket(case.input.single_use_ticket.as_ref());
        let outcome = call_artifact_verifier(
            &deps.call_deps,
            ArtifactVerifierCallParams {
                identifier: verifier,
                plan_params: case.plan_params,
            },
            ArtifactVerifierCallPayload {
                execution_context: case.execution_context,
                input: case.input,
            },
        )
        .await;
        let error = match outcome {
            Ok(output) => {
                return Err(Box::new(
                    ArtifactVerifierConsumerContractError::RefusalCaseUnexpectedlySucceeded {
                        group,
                        case_index,
                        output,
                    },
                ));
            }
            Err(err) => err,
        };
        if error.disposition() != ArtifactVerifierDisposition::ValueRefusal {
            return Err(Box::new(
                ArtifactVerifierConsumerContractError::RefusalCaseWrongDisposition {
                    group,
                    case_index,
                    error,
                },
            ));
        }
        let recovered = verify_recovered_ticket(expected_ticket, error).map_err(|mismatch| {
            Box::new(
                ArtifactVerifierConsumerContractError::SingleUseRecoveryViolation {
                    group,
                    case_index,
                    expected_ticket_form: mismatch.expected_ticket_form,
                    recovered_ticket_form: mismatch.recovered_ticket_form,
                },
            )
        })?;
        if recovered {
            *recovered_tickets = checked_add_consumer_count(*recovered_tickets, 1)
                .ok_or_else(|| Box::new(ArtifactVerifierConsumerContractError::CounterOverflow))?;
        }
        verified_count = checked_add_consumer_count(verified_count, 1)
            .ok_or_else(|| Box::new(ArtifactVerifierConsumerContractError::CounterOverflow))?;
    }
    Ok(verified_count)
}

/// Reusable `test-support` async consumer-contract runner verifying all four mandatory obligation groups (`accepted`, `unaccepted_form`, `boundary_refusal`, `malformed_or_invalid_value`) and exact unconsumed `SingleUseWrapper` move recovery (`SI-04`, `IC-02`, `XA-08`, `S30`).
pub fn run_artifact_verifier_consumer_contract<'a>(
    deps: &'a ArtifactVerifierConsumerContractDeps,
    params: ArtifactVerifierConsumerContractParams,
    payload: ArtifactVerifierConsumerContractPayload,
) -> ArtifactVerifierConsumerContractFuture<'a> {
    Box::pin(async move {
        if payload.accepted_cases.is_empty() {
            return Err(ArtifactVerifierConsumerContractError::EmptyCaseGroup {
                group: ArtifactVerifierConsumerCaseGroup::Accepted,
            });
        }
        if payload.unaccepted_form_cases.is_empty() {
            return Err(ArtifactVerifierConsumerContractError::EmptyCaseGroup {
                group: ArtifactVerifierConsumerCaseGroup::UnacceptedForm,
            });
        }
        if payload.boundary_refusal_cases.is_empty() {
            return Err(ArtifactVerifierConsumerContractError::EmptyCaseGroup {
                group: ArtifactVerifierConsumerCaseGroup::BoundaryRefusal,
            });
        }
        if payload.malformed_or_invalid_value_cases.is_empty() {
            return Err(ArtifactVerifierConsumerContractError::EmptyCaseGroup {
                group: ArtifactVerifierConsumerCaseGroup::MalformedOrInvalidValue,
            });
        }

        let producer_summary = run_artifact_verifier_producer_contract(
            &ArtifactVerifierProducerContractDeps {
                call_deps: deps.call_deps.clone(),
            },
            ArtifactVerifierProducerContractParams {
                verifier: params.verifier,
            },
            ArtifactVerifierProducerContractPayload {
                cases: payload.accepted_cases,
            },
        )
        .await
        .map_err(ArtifactVerifierConsumerContractError::ProducerObligation)?;

        let Some(registered) = deps.call_deps.get(params.verifier) else {
            return Err(ArtifactVerifierConsumerContractError::ProducerObligation(
                ArtifactVerifierProducerContractError::UnregisteredVerifier {
                    verifier: params.verifier,
                },
            ));
        };

        let mut unaccepted_form_case_count: usize = 0;
        let mut recovered_single_use_ticket_count: usize = 0;

        for (case_index, case) in payload.unaccepted_form_cases.into_iter().enumerate() {
            let expected_ticket = snapshot_ticket(case.input.single_use_ticket.as_ref());
            let expected_slot = case.expected_offending_slot;
            let outcome = registered
                .port()
                .verify_artifact(
                    ArtifactVerifierPortParams {
                        plan_params: case.plan_params,
                    },
                    ArtifactVerifierPortPayload {
                        execution_context: case.execution_context,
                        input: case.input,
                    },
                )
                .await;
            let error = match outcome {
                Ok(output) => {
                    return Err(
                        ArtifactVerifierConsumerContractError::UnacceptedFormUnexpectedlySucceeded {
                            case_index,
                            output,
                        },
                    );
                }
                Err(err) => err,
            };
            if !unaccepted_error_matches_expectation(params.verifier, expected_slot, &error) {
                return Err(
                    ArtifactVerifierConsumerContractError::UnacceptedFormWrongError {
                        case_index,
                        expected_slot,
                        error,
                    },
                );
            }
            let recovered =
                verify_recovered_ticket(expected_ticket, error).map_err(|mismatch| {
                    ArtifactVerifierConsumerContractError::SingleUseRecoveryViolation {
                        group: ArtifactVerifierConsumerCaseGroup::UnacceptedForm,
                        case_index,
                        expected_ticket_form: mismatch.expected_ticket_form,
                        recovered_ticket_form: mismatch.recovered_ticket_form,
                    }
                })?;
            if recovered {
                recovered_single_use_ticket_count =
                    checked_add_consumer_count(recovered_single_use_ticket_count, 1)
                        .ok_or(ArtifactVerifierConsumerContractError::CounterOverflow)?;
            }
            unaccepted_form_case_count = checked_add_consumer_count(unaccepted_form_case_count, 1)
                .ok_or(ArtifactVerifierConsumerContractError::CounterOverflow)?;
        }

        let boundary_refusal_case_count = run_value_refusal_group(
            deps,
            params.verifier,
            ArtifactVerifierConsumerCaseGroup::BoundaryRefusal,
            payload.boundary_refusal_cases,
            &mut recovered_single_use_ticket_count,
        )
        .await
        .map_err(|err| *err)?;

        let malformed_or_invalid_case_count = run_value_refusal_group(
            deps,
            params.verifier,
            ArtifactVerifierConsumerCaseGroup::MalformedOrInvalidValue,
            payload.malformed_or_invalid_value_cases,
            &mut recovered_single_use_ticket_count,
        )
        .await
        .map_err(|err| *err)?;

        Ok(ArtifactVerifierConsumerContractSuccessReturn {
            accepted_case_count: producer_summary.verified_case_count,
            unaccepted_form_case_count,
            boundary_refusal_case_count,
            malformed_or_invalid_case_count,
            recovered_single_use_ticket_count,
        })
    })
}
