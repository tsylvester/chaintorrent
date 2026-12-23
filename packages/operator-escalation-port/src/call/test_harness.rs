//! Shared ready-future poller and in-memory test `IOperatorEscalationPort` doubles for [`super`] unit tests.

use std::future::Future;
use std::pin::pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use crate::declaration::{
    DegradedDependencyKind, OperatorEscalationAlertProductReceiptParams,
    OperatorEscalationIdentifier, OperatorEscalationReceiptFormDescriptor,
    OperatorEscalationReceiptProductConstructorParamsOverrides, OperatorRecoveryAction,
    build_operator_escalation_receipt_product, build_raw_operator_escalation_receipt_product,
};
use crate::error::{
    OperatorEscalationDisposition, OperatorEscalationError, OperatorEscalationErrorParamsOverrides,
    OperatorEscalationTypedFailure, build_operator_escalation_error_params,
};
use crate::port::{
    EscalateIncidentFuture, EscalateIncidentParams, EscalateIncidentPayload,
    IOperatorEscalationPort, OperatorEscalationInvocationEnvelope, OperatorEscalationOutput,
    OperatorEscalationOutputOverrides, ReconcileIncidentFuture, ReconcileIncidentOutputOverrides,
    ReconcileIncidentParams, ReconcileIncidentPayload, build_operator_escalation_output,
    build_reconcile_incident_output,
};

use super::OperatorEscalationPortHandle;

pub(super) fn poll_ready_future<F: Future>(future: F) -> F::Output {
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    let mut pinned = pin!(future);
    match pinned.as_mut().poll(&mut cx) {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("in-memory test future unexpectedly returned Poll::Pending"),
    }
}

pub(super) struct SingleResponsePort {
    calls: AtomicUsize,
    last_received: Mutex<Option<(EscalateIncidentParams, EscalateIncidentPayload)>>,
    response: Mutex<Option<Result<OperatorEscalationOutput, OperatorEscalationError>>>,
}

impl SingleResponsePort {
    pub(super) fn new(response: Result<OperatorEscalationOutput, OperatorEscalationError>) -> Self {
        Self {
            calls: AtomicUsize::new(0),
            last_received: Mutex::new(None),
            response: Mutex::new(Some(response)),
        }
    }

    pub(super) fn port_handle(self: &Arc<Self>) -> OperatorEscalationPortHandle {
        let cloned: Arc<Self> = Arc::clone(self);
        cloned
    }

    pub(super) fn call_count(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }

    pub(super) fn take_received(
        &self,
    ) -> Option<(EscalateIncidentParams, EscalateIncidentPayload)> {
        self.last_received
            .lock()
            .expect("last_received mutex unpoisoned")
            .take()
    }
}

impl IOperatorEscalationPort for SingleResponsePort {
    fn escalate_incident<'a>(
        &'a self,
        params: EscalateIncidentParams,
        payload: EscalateIncidentPayload,
    ) -> EscalateIncidentFuture<'a> {
        let _ = self.calls.fetch_add(1, Ordering::SeqCst);
        *self
            .last_received
            .lock()
            .expect("last_received mutex unpoisoned") = Some((params, payload));
        let outcome = self
            .response
            .lock()
            .expect("response mutex unpoisoned")
            .take()
            .expect("SingleResponsePort invoked once");
        Box::pin(async move { outcome })
    }

    fn reconcile_incident<'a>(
        &'a self,
        _params: ReconcileIncidentParams,
        _payload: ReconcileIncidentPayload,
    ) -> ReconcileIncidentFuture<'a> {
        let output = build_reconcile_incident_output(ReconcileIncidentOutputOverrides {
            recorded_receipt: Some(None),
        });
        Box::pin(async move { Ok(output) })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) enum FaultyPortMode {
    AlwaysFail,
    WrongReceiptForm,
    MalformedReceiptBytes,
    NewlyRecordedOnResume,
    AcceptEverythingWithoutDecode,
    WrongDispositionOnDecodeFailure,
}

pub(super) struct FaultyPort {
    pub(super) mode: FaultyPortMode,
}

impl IOperatorEscalationPort for FaultyPort {
    fn escalate_incident<'a>(
        &'a self,
        params: EscalateIncidentParams,
        payload: EscalateIncidentPayload,
    ) -> EscalateIncidentFuture<'a> {
        let expected_receipt_form = params.plan_params.expected_receipt_form();
        let mode = self.mode;
        Box::pin(async move {
            match mode {
                FaultyPortMode::AlwaysFail => Err(OperatorEscalationError::new(
                    build_operator_escalation_error_params(
                        OperatorEscalationErrorParamsOverrides {
                            failure: Some(OperatorEscalationTypedFailure::LiveLeaseConflict {
                                member_identifier: Some(OperatorEscalationIdentifier::Ipc),
                            }),
                            degraded_dependency: Some(DegradedDependencyKind::DurableStore),
                            recovery_action: Some(OperatorRecoveryAction::RunGuidedRepair),
                            idempotency_key: Some(None),
                            escalated_capability: Some(None),
                        },
                    ),
                )),
                FaultyPortMode::WrongReceiptForm => {
                    let wrong_form = match expected_receipt_form {
                        OperatorEscalationReceiptFormDescriptor::HostUnresolvableLeaseRecorded => {
                            OperatorEscalationReceiptFormDescriptor::EvmUnresolvableLeaseRecorded
                        }
                        OperatorEscalationReceiptFormDescriptor::EvmUnresolvableLeaseRecorded
                        | OperatorEscalationReceiptFormDescriptor::ChainPqUnresolvableLeaseRecorded
                        | OperatorEscalationReceiptFormDescriptor::HostCompensationAlertDispatched
                        | OperatorEscalationReceiptFormDescriptor::EvmCompensationAlertDispatched
                        | OperatorEscalationReceiptFormDescriptor::ChainPqCompensationAlertDispatched => {
                            OperatorEscalationReceiptFormDescriptor::HostUnresolvableLeaseRecorded
                        }
                    };
                    Ok(build_operator_escalation_output(
                        OperatorEscalationOutputOverrides {
                            acknowledgement_receipt: Some(
                                build_operator_escalation_receipt_product(
                                    OperatorEscalationReceiptProductConstructorParamsOverrides {
                                        form_descriptor: Some(wrong_form),
                                        view: None,
                                    },
                                ),
                            ),
                        },
                    ))
                }
                FaultyPortMode::MalformedReceiptBytes => Ok(build_operator_escalation_output(
                    OperatorEscalationOutputOverrides {
                        acknowledgement_receipt: Some(
                            build_raw_operator_escalation_receipt_product(
                                expected_receipt_form,
                                Vec::new(),
                            ),
                        ),
                    },
                )),
                FaultyPortMode::NewlyRecordedOnResume
                | FaultyPortMode::AcceptEverythingWithoutDecode => Ok(
                    build_operator_escalation_output(OperatorEscalationOutputOverrides {
                        acknowledgement_receipt: Some(build_operator_escalation_receipt_product(
                            OperatorEscalationReceiptProductConstructorParamsOverrides {
                                form_descriptor: Some(expected_receipt_form),
                                view: None,
                            },
                        )),
                    }),
                ),
                FaultyPortMode::WrongDispositionOnDecodeFailure => match payload.envelope {
                    OperatorEscalationInvocationEnvelope::Fresh(input) => {
                        let expected_alert_form = params.plan_params.expected_alert_form();
                        match input.incident_alert.decode_receipt(
                            OperatorEscalationAlertProductReceiptParams {
                                accepted_form: expected_alert_form,
                            },
                        ) {
                            Ok(_) => Ok(build_operator_escalation_output(
                                OperatorEscalationOutputOverrides {
                                    acknowledgement_receipt: Some(
                                        build_operator_escalation_receipt_product(
                                            OperatorEscalationReceiptProductConstructorParamsOverrides {
                                                form_descriptor: Some(expected_receipt_form),
                                                view: None,
                                            },
                                        ),
                                    ),
                                },
                            )),
                            Err(err) => Err(OperatorEscalationError::new(
                                build_operator_escalation_error_params(
                                    OperatorEscalationErrorParamsOverrides {
                                        failure: Some(
                                            OperatorEscalationTypedFailure::MemberSource {
                                                disposition:
                                                    OperatorEscalationDisposition::PreEffectFailure,
                                                source: Box::new(err),
                                                member_identifier: Some(
                                                    OperatorEscalationIdentifier::Ipc,
                                                ),
                                            },
                                        ),
                                        degraded_dependency: Some(
                                            DegradedDependencyKind::LocalIpcChannel,
                                        ),
                                        recovery_action: Some(
                                            OperatorRecoveryAction::RunGuidedRepair,
                                        ),
                                        idempotency_key: Some(Some(payload.idempotency_key)),
                                        escalated_capability: Some(None),
                                    },
                                ),
                            )),
                        }
                    }
                    OperatorEscalationInvocationEnvelope::ResumeByKey => {
                        Ok(build_operator_escalation_output(
                            OperatorEscalationOutputOverrides::default(),
                        ))
                    }
                },
            }
        })
    }

    fn reconcile_incident<'a>(
        &'a self,
        _params: ReconcileIncidentParams,
        _payload: ReconcileIncidentPayload,
    ) -> ReconcileIncidentFuture<'a> {
        let output = build_reconcile_incident_output(ReconcileIncidentOutputOverrides {
            recorded_receipt: Some(None),
        });
        Box::pin(async move { Ok(output) })
    }
}
