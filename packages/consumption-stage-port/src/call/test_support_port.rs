//! In-folder test reference [`IConsumptionStagePort`] and fault-injection modes for [`super`] unit tests.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::arithmetic_side_effects
)]

use std::collections::BTreeMap;
use std::error::Error;
use std::fmt::{self, Display, Formatter};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};

use protocol_products::capsule_and_key_forms::{
    SingleUseEncapsulatedKeyProductReceiptParams, SingleUsePieceGroupKeyProductReceiptParams,
};
use protocol_products::deployment_identity::{
    IntervalIndexConstructorParamsOverrides, IntervalIndexFormDescriptor, IntervalIndexView,
    build_interval_index,
};

use crate::acceptance::admit_consumption_stage_composition;
use crate::declaration::{
    AttemptAuthorizationOutput, AttemptContext, AttemptContextConstructorParamsOverrides,
    ConsumptionDecryptSingleUseInputs, ConsumptionInputSlot, ConsumptionOperationKind,
    ConsumptionStageIdentifier, ConsumptionStageInput, ConsumptionStageMemberDeclaration,
    ConsumptionStageOutput, ConsumptionStagePayload, IntervalZeroizationOutput,
    build_attempt_context, build_consumption_stage_member_declaration,
};
use crate::error::{
    ConsumptionFailedCapability, ConsumptionRecoveryAction, ConsumptionStageDisposition,
    ConsumptionStageError, ConsumptionStageMemberErrorParams, ConsumptionStageRefusalDetail,
    ConsumptionStageRefusalErrorParams, PendingSettlementCeilingReport,
    PendingSettlementCeilingReportParams,
};
use crate::port::{
    ConsumptionStageCallFuture, ConsumptionStageCallReturn, ConsumptionStagePortParams,
    IConsumptionStagePort,
};

use super::contract_forms::extract_consumption_stage_input_forms;
use super::interface::ConsumptionStageCallDeps;
use super::interface_contract::ConsumptionStageConformanceDefect;
use super::mock::{ConsumptionStageCallDepsOverrides, build_consumption_stage_call_deps};
use super::test_support_ops::{
    build_authorize_output_with_fault, build_zeroization_output_with_fault,
};
use super::test_support_receipts::{
    build_conforming_decrypt_output, decode_attempt_context_receipts, decode_unwrap_receipts,
};

pub(super) fn block_on_future<F: Future>(future: F) -> F::Output {
    let mut pinned = Box::pin(future);
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0..1_024 {
        if let Poll::Ready(value) = pinned.as_mut().poll(&mut cx) {
            return value;
        }
    }
    panic!("test future exceeded 1_024 polls without resolving");
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct OpaqueMemberDiagnosticError {
    pub(super) message: String,
}

impl Display for OpaqueMemberDiagnosticError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl Error for OpaqueMemberDiagnosticError {}

#[derive(Clone, Debug)]
pub(super) enum PortFaultMode {
    None,
    YieldOnceBeforeReady,
    ReturnWrongOperationOutput,
    ReturnWrongIntervalOutputWithOverflowSingleUse,
    ReturnOpaqueMemberError,
    ReturnPendingSettlementRetryExhausted,
    InjectConformanceDefect(ConsumptionStageConformanceDefect),
    FailAcceptedCaseWithRefusal,
    AcceptMalformedEncoding,
    MalformedEncodingWrongDisposition,
    DropRecoveredSingleUseOnRefusal,
    MutateRecoveredSingleUseOnRefusal,
    AcceptPairwiseEnvelope,
    LeakSecretInErrorDisplay,
    LeakSecretInAbsentPlaintextOutput,
}

pub(super) struct ReferenceConsumptionStagePort {
    pub(super) declaration: ConsumptionStageMemberDeclaration,
    pub(super) fault: PortFaultMode,
    pub(super) invoke_count: Arc<AtomicUsize>,
    pub(super) dropped_pending: Arc<AtomicBool>,
}

impl ReferenceConsumptionStagePort {
    pub(super) fn new_with_fault(
        declaration: ConsumptionStageMemberDeclaration,
        fault: PortFaultMode,
    ) -> Self {
        Self {
            declaration,
            fault,
            invoke_count: Arc::new(AtomicUsize::new(0)),
            dropped_pending: Arc::new(AtomicBool::new(false)),
        }
    }

    pub(super) fn new_conforming() -> Self {
        Self::new_with_fault(
            build_consumption_stage_member_declaration(Default::default()),
            PortFaultMode::None,
        )
    }
}

pub(super) fn plan_aligned_attempt_context() -> AttemptContext {
    build_attempt_context(AttemptContextConstructorParamsOverrides {
        interval_index: Some(build_interval_index(
            IntervalIndexConstructorParamsOverrides {
                form_descriptor: Some(IntervalIndexFormDescriptor::UnconstrainedU64),
                view: Some(IntervalIndexView { interval: 0_u64 }),
            },
        )),
        ..Default::default()
    })
}

pub(super) fn make_deps_with_port(port: ReferenceConsumptionStagePort) -> ConsumptionStageCallDeps {
    let mut members: BTreeMap<ConsumptionStageIdentifier, Box<dyn IConsumptionStagePort>> =
        BTreeMap::new();
    members.insert(ConsumptionStageIdentifier::ReadPath, Box::new(port));
    build_consumption_stage_call_deps(ConsumptionStageCallDepsOverrides {
        members: Some(members),
    })
}

struct PendingOnceFuture {
    yielded: bool,
    result: Option<ConsumptionStageCallReturn>,
    dropped_pending: Arc<AtomicBool>,
}

impl Future for PendingOnceFuture {
    type Output = ConsumptionStageCallReturn;

    fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        if !this.yielded {
            this.yielded = true;
            return Poll::Pending;
        }
        Poll::Ready(this.result.take().expect("polled once after Ready"))
    }
}

impl Drop for PendingOnceFuture {
    fn drop(&mut self) {
        if self.result.is_some() {
            self.dropped_pending.store(true, Ordering::SeqCst);
        }
    }
}

fn leak_canary_bytes_from_single_use(items: &[ConsumptionDecryptSingleUseInputs]) -> String {
    for item in items {
        match item {
            ConsumptionDecryptSingleUseInputs::PieceGroupKey(p) => {
                if let Ok(view) = p.decode_receipt(SingleUsePieceGroupKeyProductReceiptParams {
                    accepted_form: p.form_descriptor(),
                }) {
                    return format!("{:?}", view.key_material.expose_secret_bytes());
                }
            }
            ConsumptionDecryptSingleUseInputs::EncapsulatedKey(p) => {
                if let Ok(view) = p.decode_receipt(SingleUseEncapsulatedKeyProductReceiptParams {
                    accepted_form: p.form_descriptor(),
                }) {
                    return format!("{:?}", view.key_material.expose_secret_bytes());
                }
            }
            ConsumptionDecryptSingleUseInputs::RawMemoryOnlySecret(_) => {}
        }
    }
    String::new()
}

fn make_refusal_err(
    disposition: ConsumptionStageDisposition,
    operation: ConsumptionOperationKind,
    slot: ConsumptionInputSlot,
    unconsumed: Vec<ConsumptionDecryptSingleUseInputs>,
) -> ConsumptionStageCallReturn {
    Err(
        ConsumptionStageError::try_from_refusal(ConsumptionStageRefusalErrorParams {
            disposition,
            operation,
            failed_capability: ConsumptionFailedCapability::ReceiptValidation,
            recovery_action: ConsumptionRecoveryAction::AlignPlanDeclarationAndRetry,
            detail: ConsumptionStageRefusalDetail::ReceiptFormRefusal {
                expected_slot: slot,
            },
            unconsumed_single_use_inputs: unconsumed,
        })
        .expect("valid refusal error"),
    )
}

impl IConsumptionStagePort for ReferenceConsumptionStagePort {
    fn invoke<'a>(
        &'a self,
        params: ConsumptionStagePortParams,
        payload: ConsumptionStagePayload,
    ) -> ConsumptionStageCallFuture<'a> {
        self.invoke_count.fetch_add(1, Ordering::SeqCst);
        let operation = params.plan_params.operation();

        let result: ConsumptionStageCallReturn = match &self.fault {
            PortFaultMode::ReturnWrongOperationOutput => {
                let wrong = match operation {
                    ConsumptionOperationKind::AuthorizeAttempt => {
                        ConsumptionStageOutput::IntervalZeroization(
                            IntervalZeroizationOutput::DestroyedAtHardTier,
                        )
                    }
                    ConsumptionOperationKind::UnwrapCredentialAndDecryptGroup
                    | ConsumptionOperationKind::EvaluateIntervalZeroization => {
                        ConsumptionStageOutput::AttemptAuthorization(AttemptAuthorizationOutput {
                            results: Vec::new(),
                            page_offset: 0,
                            has_more: false,
                        })
                    }
                };
                Ok(wrong)
            }
            PortFaultMode::ReturnWrongIntervalOutputWithOverflowSingleUse => {
                let count = usize::try_from(crate::declaration::MAX_DECRYPT_PIECE_RANGE_COUNT)
                    .expect("fits")
                    + 2;
                let items = (0..count)
                    .map(|_| {
                        ConsumptionDecryptSingleUseInputs::RawMemoryOnlySecret(
                            crate::declaration::build_memory_only_single_use_decrypt_secret(
                                Default::default(),
                            ),
                        )
                    })
                    .collect();
                Ok(ConsumptionStageOutput::IntervalZeroization(
                    IntervalZeroizationOutput::Continued {
                        retained_single_use_inputs: items,
                    },
                ))
            }
            PortFaultMode::ReturnOpaqueMemberError => {
                let unconsumed = match payload.input {
                    ConsumptionStageInput::AuthorizeAttempt(_) => Vec::new(),
                    ConsumptionStageInput::UnwrapCredentialAndDecryptGroup(b) => {
                        b.single_use_decrypt_inputs
                    }
                    ConsumptionStageInput::EvaluateIntervalZeroization(b) => {
                        b.live_single_use_inputs
                    }
                };
                Err(ConsumptionStageError::try_from_member_source(
                    ConsumptionStageMemberErrorParams {
                        disposition: ConsumptionStageDisposition::PreEffectFailure,
                        operation,
                        failed_capability: ConsumptionFailedCapability::CustodyAccess,
                        recovery_action:
                            ConsumptionRecoveryAction::InspectMemberDiagnosticsAndEscalate,
                        source: Box::new(OpaqueMemberDiagnosticError {
                            message: "opaque member failure".to_owned(),
                        }),
                        unconsumed_single_use_inputs: unconsumed,
                    },
                )
                .expect("valid member source error"))
            }
            PortFaultMode::ReturnPendingSettlementRetryExhausted => {
                let backoff = params.plan_params.pending_settlement_backoff();
                let ceiling_report =
                    PendingSettlementCeilingReport::try_new(PendingSettlementCeilingReportParams {
                        attempts_made: backoff.max_attempts(),
                        max_attempts: backoff.max_attempts(),
                        max_delay_millis: backoff.max_delay_millis(),
                        total_deadline_millis: backoff.total_deadline_millis(),
                    })
                    .expect("valid ceiling report");
                Err(
                    ConsumptionStageError::try_from_refusal(ConsumptionStageRefusalErrorParams {
                        disposition: ConsumptionStageDisposition::PreEffectFailure,
                        operation,
                        failed_capability: ConsumptionFailedCapability::QuorumAuthorization,
                        recovery_action: ConsumptionRecoveryAction::RetryWithBoundedBackoff,
                        detail: ConsumptionStageRefusalDetail::PendingSettlementRetryExhausted {
                            ceiling_report,
                        },
                        unconsumed_single_use_inputs: Vec::new(),
                    })
                    .expect("valid retry exhausted error"),
                )
            }
            PortFaultMode::FailAcceptedCaseWithRefusal => {
                let unconsumed = match payload.input {
                    ConsumptionStageInput::AuthorizeAttempt(_) => Vec::new(),
                    ConsumptionStageInput::UnwrapCredentialAndDecryptGroup(b) => {
                        b.single_use_decrypt_inputs
                    }
                    ConsumptionStageInput::EvaluateIntervalZeroization(b) => {
                        b.live_single_use_inputs
                    }
                };
                make_refusal_err(
                    ConsumptionStageDisposition::PreEffectFailure,
                    operation,
                    ConsumptionInputSlot::AttemptContext,
                    unconsumed,
                )
            }
            PortFaultMode::None
            | PortFaultMode::YieldOnceBeforeReady
            | PortFaultMode::InjectConformanceDefect(_)
            | PortFaultMode::AcceptMalformedEncoding
            | PortFaultMode::MalformedEncodingWrongDisposition
            | PortFaultMode::DropRecoveredSingleUseOnRefusal
            | PortFaultMode::MutateRecoveredSingleUseOnRefusal
            | PortFaultMode::AcceptPairwiseEnvelope
            | PortFaultMode::LeakSecretInErrorDisplay
            | PortFaultMode::LeakSecretInAbsentPlaintextOutput => {
                self.execute_normal_or_defect(params, payload)
            }
        };

        if matches!(self.fault, PortFaultMode::YieldOnceBeforeReady) {
            Box::pin(PendingOnceFuture {
                yielded: false,
                result: Some(result),
                dropped_pending: Arc::clone(&self.dropped_pending),
            })
        } else {
            Box::pin(std::future::ready(result))
        }
    }
}

impl ReferenceConsumptionStagePort {
    fn execute_normal_or_defect(
        &self,
        params: ConsumptionStagePortParams,
        payload: ConsumptionStagePayload,
    ) -> ConsumptionStageCallReturn {
        let operation = params.plan_params.operation();
        let skip_pairwise = matches!(self.fault, PortFaultMode::AcceptPairwiseEnvelope);
        let forms = extract_consumption_stage_input_forms(&payload.input);
        let acceptance_res =
            admit_consumption_stage_composition(&self.declaration, &params.plan_params, &forms);
        if acceptance_res.is_err() && !skip_pairwise {
            let unconsumed = match payload.input {
                ConsumptionStageInput::AuthorizeAttempt(_) => Vec::new(),
                ConsumptionStageInput::UnwrapCredentialAndDecryptGroup(b) => {
                    b.single_use_decrypt_inputs
                }
                ConsumptionStageInput::EvaluateIntervalZeroization(b) => b.live_single_use_inputs,
            };
            return self.handle_refusal(operation, ConsumptionInputSlot::Envelope, unconsumed);
        }

        match payload.input {
            ConsumptionStageInput::AuthorizeAttempt(auth_in) => {
                for ctx in &auth_in.attempt_contexts {
                    if let Err(slot) = decode_attempt_context_receipts(ctx, &params.plan_params)
                        && !matches!(self.fault, PortFaultMode::AcceptMalformedEncoding)
                    {
                        return self.handle_refusal(operation, slot, Vec::new());
                    }
                }
                Ok(build_authorize_output_with_fault(
                    auth_in,
                    &params.plan_params,
                    &self.fault,
                ))
            }
            ConsumptionStageInput::UnwrapCredentialAndDecryptGroup(unwrap_in) => {
                if let Err(slot) =
                    decode_unwrap_receipts(&unwrap_in, &params.plan_params, skip_pairwise)
                    && !matches!(self.fault, PortFaultMode::AcceptMalformedEncoding)
                {
                    return self.handle_refusal(
                        operation,
                        slot,
                        unwrap_in.single_use_decrypt_inputs,
                    );
                }
                Ok(ConsumptionStageOutput::DecryptedPieceGroup(
                    build_conforming_decrypt_output(&unwrap_in, &params.plan_params, &self.fault),
                ))
            }
            ConsumptionStageInput::EvaluateIntervalZeroization(zero_in) => {
                if let Err(slot) =
                    decode_attempt_context_receipts(&zero_in.attempt_context, &params.plan_params)
                    && !matches!(self.fault, PortFaultMode::AcceptMalformedEncoding)
                {
                    return self.handle_refusal(operation, slot, zero_in.live_single_use_inputs);
                }
                Ok(build_zeroization_output_with_fault(
                    *zero_in,
                    &params.plan_params,
                    &self.fault,
                ))
            }
        }
    }

    fn handle_refusal(
        &self,
        operation: ConsumptionOperationKind,
        slot: ConsumptionInputSlot,
        mut unconsumed: Vec<ConsumptionDecryptSingleUseInputs>,
    ) -> ConsumptionStageCallReturn {
        match &self.fault {
            PortFaultMode::MalformedEncodingWrongDisposition => make_refusal_err(
                ConsumptionStageDisposition::PreEffectFailure,
                operation,
                slot,
                unconsumed,
            ),
            PortFaultMode::DropRecoveredSingleUseOnRefusal => {
                unconsumed.clear();
                make_refusal_err(
                    ConsumptionStageDisposition::ValueRefusal,
                    operation,
                    slot,
                    unconsumed,
                )
            }
            PortFaultMode::MutateRecoveredSingleUseOnRefusal => {
                if !unconsumed.is_empty() {
                    unconsumed[0] = ConsumptionDecryptSingleUseInputs::RawMemoryOnlySecret(
                        crate::declaration::build_memory_only_single_use_decrypt_secret(
                            Default::default(),
                        ),
                    );
                }
                make_refusal_err(
                    ConsumptionStageDisposition::ValueRefusal,
                    operation,
                    slot,
                    unconsumed,
                )
            }
            PortFaultMode::LeakSecretInErrorDisplay => {
                let leaked = leak_canary_bytes_from_single_use(&unconsumed);
                Err(ConsumptionStageError::try_from_member_source(
                    ConsumptionStageMemberErrorParams {
                        disposition: ConsumptionStageDisposition::ValueRefusal,
                        operation,
                        failed_capability: ConsumptionFailedCapability::ReceiptValidation,
                        recovery_action: ConsumptionRecoveryAction::AlignPlanDeclarationAndRetry,
                        source: Box::new(OpaqueMemberDiagnosticError {
                            message: format!("leaked secret: {leaked}"),
                        }),
                        unconsumed_single_use_inputs: unconsumed,
                    },
                )
                .expect("valid leaking member error"))
            }
            PortFaultMode::None
            | PortFaultMode::YieldOnceBeforeReady
            | PortFaultMode::ReturnWrongOperationOutput
            | PortFaultMode::ReturnWrongIntervalOutputWithOverflowSingleUse
            | PortFaultMode::ReturnOpaqueMemberError
            | PortFaultMode::ReturnPendingSettlementRetryExhausted
            | PortFaultMode::InjectConformanceDefect(_)
            | PortFaultMode::FailAcceptedCaseWithRefusal
            | PortFaultMode::AcceptMalformedEncoding
            | PortFaultMode::AcceptPairwiseEnvelope
            | PortFaultMode::LeakSecretInAbsentPlaintextOutput => make_refusal_err(
                ConsumptionStageDisposition::ValueRefusal,
                operation,
                slot,
                unconsumed,
            ),
        }
    }
}
