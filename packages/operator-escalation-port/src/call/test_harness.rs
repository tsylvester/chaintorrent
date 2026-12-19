//! Shared ready-future poller, `tracing` telemetry capture subscriber, and in-memory test `IOperatorEscalationPort` doubles for [`super`] unit tests.

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::thread::{self, ThreadId};

use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::subscriber::DefaultGuard;
use tracing::{Event, Metadata, Subscriber};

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

#[derive(Clone, Debug, Default)]
pub(super) struct RecordedTelemetry {
    pub(super) span_fields: BTreeMap<String, String>,
    pub(super) event_fields: BTreeMap<String, String>,
}

struct MapFieldVisitor<'a> {
    target: &'a mut BTreeMap<String, String>,
}

impl Visit for MapFieldVisitor<'_> {
    fn record_str(&mut self, field: &Field, value: &str) {
        let _ = self
            .target
            .insert(field.name().to_owned(), value.to_owned());
    }

    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        let _ = self
            .target
            .insert(field.name().to_owned(), format!("{value:?}"));
    }
}

struct TelemetryCaptureSubscriber {
    owner_thread: ThreadId,
    state: Arc<Mutex<RecordedTelemetry>>,
    next_id: AtomicUsize,
}

impl TelemetryCaptureSubscriber {
    fn new(owner_thread: ThreadId, state: Arc<Mutex<RecordedTelemetry>>) -> Self {
        Self {
            owner_thread,
            state,
            next_id: AtomicUsize::new(1),
        }
    }

    fn is_owner_thread(&self) -> bool {
        thread::current().id() == self.owner_thread
    }
}

impl Subscriber for TelemetryCaptureSubscriber {
    fn enabled(&self, _metadata: &Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, span: &Attributes<'_>) -> Id {
        let raw_id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let non_zero = u64::try_from(raw_id.max(1)).unwrap_or(1_u64);
        if self.is_owner_thread() {
            let mut guard = match self.state.lock() {
                Ok(locked) => locked,
                Err(poisoned) => poisoned.into_inner(),
            };
            let mut visitor = MapFieldVisitor {
                target: &mut guard.span_fields,
            };
            span.record(&mut visitor);
        }
        Id::from_u64(non_zero)
    }

    fn record(&self, _span: &Id, values: &Record<'_>) {
        if self.is_owner_thread() {
            let mut guard = match self.state.lock() {
                Ok(locked) => locked,
                Err(poisoned) => poisoned.into_inner(),
            };
            let mut visitor = MapFieldVisitor {
                target: &mut guard.span_fields,
            };
            values.record(&mut visitor);
        }
    }

    fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

    fn event(&self, event: &Event<'_>) {
        if self.is_owner_thread() {
            let mut guard = match self.state.lock() {
                Ok(locked) => locked,
                Err(poisoned) => poisoned.into_inner(),
            };
            let mut visitor = MapFieldVisitor {
                target: &mut guard.event_fields,
            };
            event.record(&mut visitor);
        }
    }

    fn enter(&self, _span: &Id) {}

    fn exit(&self, _span: &Id) {}
}

struct ThreadTelemetryGuard {
    _subscriber_guard: DefaultGuard,
    state: Arc<Mutex<RecordedTelemetry>>,
}

impl ThreadTelemetryGuard {
    fn install() -> Self {
        let state = Arc::new(Mutex::new(RecordedTelemetry::default()));
        let subscriber =
            TelemetryCaptureSubscriber::new(thread::current().id(), Arc::clone(&state));
        let subscriber_guard = tracing::subscriber::set_default(subscriber);
        Self {
            _subscriber_guard: subscriber_guard,
            state,
        }
    }

    fn snapshot(&self) -> RecordedTelemetry {
        match self.state.lock() {
            Ok(locked) => locked.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }
}

pub(super) fn poll_future_with_telemetry<F, T>(future: F) -> (T, RecordedTelemetry)
where
    F: Future<Output = T>,
{
    let telemetry_guard = ThreadTelemetryGuard::install();
    let output = poll_ready_future(future);
    let captured = telemetry_guard.snapshot();
    drop(telemetry_guard);
    (output, captured)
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
