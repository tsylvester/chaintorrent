//! Private dispatch validation, single-use extraction/bounding, and member invocation helpers for [`super::dispatch::call_consumption_stage`].

use crate::declaration::{
    ConsumptionDecryptSingleUseInputs, ConsumptionInputSlot, ConsumptionOperationKind,
    ConsumptionStageInput, ConsumptionStageOutput, ConsumptionStagePayload,
    IntervalZeroizationOutput, MAX_DECRYPT_PIECE_RANGE_COUNT, MIN_DECRYPT_PIECE_RANGE_COUNT,
};
use crate::error::{
    ConsumptionFailedCapability, ConsumptionRecoveryAction, ConsumptionStageDisposition,
    ConsumptionStageError, ConsumptionStageRefusalDetail, ConsumptionStageRefusalErrorParams,
};
use crate::port::{ConsumptionStageCallReturn, ConsumptionStagePortParams};

use super::instrumentation::{
    emit_max_batch_size_bound_event, emit_max_decrypt_piece_range_bound_event,
};
use super::interface::{ConsumptionStageCallDeps, ConsumptionStageCallParams};

fn max_single_use_count() -> usize {
    usize::try_from(MAX_DECRYPT_PIECE_RANGE_COUNT).unwrap_or(usize::MAX)
}

const fn input_operation(input: &ConsumptionStageInput) -> ConsumptionOperationKind {
    match input {
        ConsumptionStageInput::AuthorizeAttempt(_) => ConsumptionOperationKind::AuthorizeAttempt,
        ConsumptionStageInput::UnwrapCredentialAndDecryptGroup(_) => {
            ConsumptionOperationKind::UnwrapCredentialAndDecryptGroup
        }
        ConsumptionStageInput::EvaluateIntervalZeroization(_) => {
            ConsumptionOperationKind::EvaluateIntervalZeroization
        }
    }
}

const fn output_operation(output: &ConsumptionStageOutput) -> ConsumptionOperationKind {
    match output {
        ConsumptionStageOutput::AttemptAuthorization(_) => {
            ConsumptionOperationKind::AuthorizeAttempt
        }
        ConsumptionStageOutput::DecryptedPieceGroup(_) => {
            ConsumptionOperationKind::UnwrapCredentialAndDecryptGroup
        }
        ConsumptionStageOutput::IntervalZeroization(_) => {
            ConsumptionOperationKind::EvaluateIntervalZeroization
        }
    }
}

const fn mismatch_expected_slot(operation: ConsumptionOperationKind) -> ConsumptionInputSlot {
    match operation {
        ConsumptionOperationKind::AuthorizeAttempt
        | ConsumptionOperationKind::EvaluateIntervalZeroization => {
            ConsumptionInputSlot::AttemptContext
        }
        ConsumptionOperationKind::UnwrapCredentialAndDecryptGroup => ConsumptionInputSlot::HashCard,
    }
}

fn extract_input_single_use(
    input: ConsumptionStageInput,
) -> Vec<ConsumptionDecryptSingleUseInputs> {
    match input {
        ConsumptionStageInput::AuthorizeAttempt(_) => Vec::new(),
        ConsumptionStageInput::UnwrapCredentialAndDecryptGroup(boxed) => {
            boxed.single_use_decrypt_inputs
        }
        ConsumptionStageInput::EvaluateIntervalZeroization(boxed) => boxed.live_single_use_inputs,
    }
}

fn extract_output_single_use(
    output: ConsumptionStageOutput,
) -> Vec<ConsumptionDecryptSingleUseInputs> {
    match output {
        ConsumptionStageOutput::AttemptAuthorization(_)
        | ConsumptionStageOutput::DecryptedPieceGroup(_) => Vec::new(),
        ConsumptionStageOutput::IntervalZeroization(zero_out) => match zero_out {
            IntervalZeroizationOutput::Continued {
                retained_single_use_inputs,
            }
            | IntervalZeroizationOutput::StoppedNewAttempts {
                retained_single_use_inputs,
            } => retained_single_use_inputs,
            IntervalZeroizationOutput::DestroyedAtHardTier
            | IntervalZeroizationOutput::PurgedForRevokedDevice => Vec::new(),
        },
    }
}

fn bound_single_use_inputs(
    operation: ConsumptionOperationKind,
    mut inputs: Vec<ConsumptionDecryptSingleUseInputs>,
) -> Vec<ConsumptionDecryptSingleUseInputs> {
    let max_count = max_single_use_count();
    let actual_count = inputs.len();
    if actual_count > max_count {
        emit_max_decrypt_piece_range_bound_event(operation, actual_count, max_count);
        let overflow_tail = inputs.split_off(max_count);
        drop(overflow_tail);
    }
    inputs
}

fn build_value_refusal_error(
    operation: ConsumptionOperationKind,
    failed_capability: ConsumptionFailedCapability,
    recovery_action: ConsumptionRecoveryAction,
    detail: ConsumptionStageRefusalDetail,
    unconsumed_single_use_inputs: Vec<ConsumptionDecryptSingleUseInputs>,
) -> ConsumptionStageError {
    match ConsumptionStageError::try_from_refusal(ConsumptionStageRefusalErrorParams {
        disposition: ConsumptionStageDisposition::ValueRefusal,
        operation,
        failed_capability,
        recovery_action,
        detail,
        unconsumed_single_use_inputs,
    }) {
        Ok(error) => error,
        Err(build_err) => {
            unreachable!(
                "ValueRefusal with bounded single-use inputs and compatible refusal detail always builds: {build_err}"
            )
        }
    }
}

pub(super) async fn execute_consumption_stage_call(
    deps: &ConsumptionStageCallDeps,
    params: ConsumptionStageCallParams,
    payload: ConsumptionStagePayload,
) -> ConsumptionStageCallReturn {
    let expected_operation = params.plan_params.operation();
    let Some(member) = deps.members.get(&params.identifier) else {
        let recovered =
            bound_single_use_inputs(expected_operation, extract_input_single_use(payload.input));
        return Err(build_value_refusal_error(
            expected_operation,
            ConsumptionFailedCapability::FamilyDispatch,
            ConsumptionRecoveryAction::AlignPlanDeclarationAndRetry,
            ConsumptionStageRefusalDetail::UnselectedIdentifier {
                identifier: params.identifier,
            },
            recovered,
        ));
    };

    if input_operation(&payload.input) != expected_operation {
        let recovered =
            bound_single_use_inputs(expected_operation, extract_input_single_use(payload.input));
        return Err(build_value_refusal_error(
            expected_operation,
            ConsumptionFailedCapability::ReceiptValidation,
            ConsumptionRecoveryAction::AlignPlanDeclarationAndRetry,
            ConsumptionStageRefusalDetail::ReceiptFormRefusal {
                expected_slot: mismatch_expected_slot(expected_operation),
            },
            recovered,
        ));
    }

    let max_single_use = max_single_use_count();
    let single_use_len = match &payload.input {
        ConsumptionStageInput::AuthorizeAttempt(_) => 0_usize,
        ConsumptionStageInput::UnwrapCredentialAndDecryptGroup(boxed) => {
            boxed.single_use_decrypt_inputs.len()
        }
        ConsumptionStageInput::EvaluateIntervalZeroization(boxed) => {
            boxed.live_single_use_inputs.len()
        }
    };
    if single_use_len > max_single_use {
        let recovered =
            bound_single_use_inputs(expected_operation, extract_input_single_use(payload.input));
        return Err(build_value_refusal_error(
            expected_operation,
            ConsumptionFailedCapability::ReceiptValidation,
            ConsumptionRecoveryAction::AlignPlanDeclarationAndRetry,
            ConsumptionStageRefusalDetail::ReceiptFormRefusal {
                expected_slot: ConsumptionInputSlot::SingleUseDecryptInput,
            },
            recovered,
        ));
    }

    match &payload.input {
        ConsumptionStageInput::AuthorizeAttempt(auth_input) => {
            let max_batch = params.plan_params.max_batch_size();
            let max_batch_usize = usize::from(max_batch);
            if auth_input.attempt_contexts.is_empty()
                || auth_input.attempt_contexts.len() > max_batch_usize
                || auth_input.page_limit == 0_u16
                || auth_input.page_limit > max_batch
            {
                emit_max_batch_size_bound_event(
                    expected_operation,
                    auth_input.attempt_contexts.len(),
                    auth_input.page_limit,
                    max_batch,
                );
                return Err(build_value_refusal_error(
                    expected_operation,
                    ConsumptionFailedCapability::ReceiptValidation,
                    ConsumptionRecoveryAction::AlignPlanDeclarationAndRetry,
                    ConsumptionStageRefusalDetail::ReceiptFormRefusal {
                        expected_slot: ConsumptionInputSlot::AttemptContext,
                    },
                    Vec::new(),
                ));
            }
        }
        ConsumptionStageInput::UnwrapCredentialAndDecryptGroup(unwrap_input) => {
            if unwrap_input.piece_range_count < MIN_DECRYPT_PIECE_RANGE_COUNT
                || unwrap_input.piece_range_count > MAX_DECRYPT_PIECE_RANGE_COUNT
            {
                let range_as_usize =
                    usize::try_from(unwrap_input.piece_range_count).unwrap_or(usize::MAX);
                emit_max_decrypt_piece_range_bound_event(
                    expected_operation,
                    range_as_usize,
                    max_single_use,
                );
                let recovered = extract_input_single_use(payload.input);
                return Err(build_value_refusal_error(
                    expected_operation,
                    ConsumptionFailedCapability::ReceiptValidation,
                    ConsumptionRecoveryAction::AlignPlanDeclarationAndRetry,
                    ConsumptionStageRefusalDetail::ReceiptFormRefusal {
                        expected_slot: ConsumptionInputSlot::PieceGeometry,
                    },
                    recovered,
                ));
            }
        }
        ConsumptionStageInput::EvaluateIntervalZeroization(_) => {}
    }

    let member_result = member
        .invoke(
            ConsumptionStagePortParams {
                plan_params: params.plan_params,
            },
            payload,
        )
        .await;

    match member_result {
        Ok(output) => {
            if output_operation(&output) != expected_operation {
                let recovered =
                    bound_single_use_inputs(expected_operation, extract_output_single_use(output));
                return Err(build_value_refusal_error(
                    expected_operation,
                    ConsumptionFailedCapability::FamilyDispatch,
                    ConsumptionRecoveryAction::InspectMemberDiagnosticsAndEscalate,
                    ConsumptionStageRefusalDetail::ReceiptFormRefusal {
                        expected_slot: mismatch_expected_slot(expected_operation),
                    },
                    recovered,
                ));
            }
            Ok(output)
        }
        Err(error) => Err(error),
    }
}
