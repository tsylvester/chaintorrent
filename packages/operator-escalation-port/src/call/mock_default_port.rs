//! Internal default in-memory [`IOperatorEscalationPort`] backing [`super::mock::build_operator_escalation_call_deps`].

use std::collections::BTreeMap;
use std::sync::Mutex;

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;

use crate::declaration::{
    DegradedDependencyKind, EscalationRecordDisposition,
    OperatorEscalationAlertProductReceiptParams, OperatorEscalationIdentifier,
    OperatorEscalationInputSlot, OperatorEscalationReceiptProduct,
    OperatorEscalationReceiptProductConstructorParams, OperatorEscalationReceiptView,
    OperatorRecoveryAction,
};
use crate::error::{
    OperatorEscalationDisposition, OperatorEscalationError, OperatorEscalationErrorParams,
    OperatorEscalationTypedFailure,
};
use crate::port::{
    EscalateIncidentFuture, EscalateIncidentParams, EscalateIncidentPayload,
    IOperatorEscalationPort, OperatorEscalationInvocationEnvelope, OperatorEscalationOutput,
    ReconcileIncidentFuture, ReconcileIncidentOutput, ReconcileIncidentParams,
    ReconcileIncidentPayload,
};

pub(super) struct DefaultBuiltOperatorEscalationPort {
    recorded: Mutex<BTreeMap<StageIdempotencyKey, OperatorEscalationReceiptView>>,
}

impl DefaultBuiltOperatorEscalationPort {
    pub(super) fn new() -> Self {
        Self {
            recorded: Mutex::new(BTreeMap::new()),
        }
    }
}

impl IOperatorEscalationPort for DefaultBuiltOperatorEscalationPort {
    fn escalate_incident<'a>(
        &'a self,
        params: EscalateIncidentParams,
        payload: EscalateIncidentPayload,
    ) -> EscalateIncidentFuture<'a> {
        Box::pin(async move {
            let expected_alert_form = params.plan_params.expected_alert_form();
            let expected_receipt_form = params.plan_params.expected_receipt_form();
            match payload.envelope {
                OperatorEscalationInvocationEnvelope::Fresh(input) => {
                    let received_form = input.incident_alert.form_descriptor();
                    if received_form != expected_alert_form {
                        return Err(OperatorEscalationError::new(
                            OperatorEscalationErrorParams {
                                failure: OperatorEscalationTypedFailure::ReceiptFormRefusal {
                                    expected_slot: OperatorEscalationInputSlot::IncidentAlert,
                                    received_form,
                                    member_identifier: Some(OperatorEscalationIdentifier::Ipc),
                                },
                                degraded_dependency: DegradedDependencyKind::LocalIpcChannel,
                                recovery_action: OperatorRecoveryAction::RunGuidedRepair,
                                idempotency_key: Some(payload.idempotency_key),
                                escalated_capability: None,
                            },
                        ));
                    }
                    let decoded = input
                        .incident_alert
                        .decode_receipt(OperatorEscalationAlertProductReceiptParams {
                            accepted_form: expected_alert_form,
                        })
                        .map_err(|err| {
                            OperatorEscalationError::new(OperatorEscalationErrorParams {
                                failure: OperatorEscalationTypedFailure::MemberSource {
                                    disposition: OperatorEscalationDisposition::ValueRefusal,
                                    source: Box::new(err),
                                    member_identifier: Some(OperatorEscalationIdentifier::Ipc),
                                },
                                degraded_dependency: DegradedDependencyKind::LocalIpcChannel,
                                recovery_action: OperatorRecoveryAction::RunGuidedRepair,
                                idempotency_key: Some(payload.idempotency_key),
                                escalated_capability: None,
                            })
                        })?;
                    let diag = decoded.diagnostic();
                    let view = {
                        let mut guard = match self.recorded.lock() {
                            Ok(locked) => locked,
                            Err(poisoned) => poisoned.into_inner(),
                        };
                        if let Some(existing) = guard.get(&payload.idempotency_key) {
                            if existing.alert_fingerprint != diag.input_fingerprint {
                                return Err(OperatorEscalationError::new(
                                    OperatorEscalationErrorParams {
                                        failure:
                                            OperatorEscalationTypedFailure::KeyPayloadMismatch {
                                                member_identifier: Some(
                                                    OperatorEscalationIdentifier::Ipc,
                                                ),
                                            },
                                        degraded_dependency: DegradedDependencyKind::DurableStore,
                                        recovery_action: OperatorRecoveryAction::RunGuidedRepair,
                                        idempotency_key: Some(payload.idempotency_key),
                                        escalated_capability: Some(diag.failed_capability),
                                    },
                                ));
                            }
                            OperatorEscalationReceiptView {
                                record_disposition: EscalationRecordDisposition::DeduplicatedReplay,
                                ..*existing
                            }
                        } else {
                            let fresh_view = OperatorEscalationReceiptView {
                                idempotency_key: diag.idempotency_key,
                                fencing_token: diag.fencing_token,
                                alert_fingerprint: diag.input_fingerprint,
                                failed_capability: diag.failed_capability,
                                degraded_dependency: diag.degraded_dependency,
                                compatibility_status: diag.compatibility_status,
                                durable_job_state: diag.durable_job_state,
                                recovery_action: diag.recovery_action,
                                record_disposition: EscalationRecordDisposition::NewlyRecorded,
                                recorded_at_unix_millis: diag.escalated_at_unix_millis,
                            };
                            let _ = guard.insert(payload.idempotency_key, fresh_view);
                            fresh_view
                        }
                    };
                    let acknowledgement_receipt = OperatorEscalationReceiptProduct::try_new(
                        OperatorEscalationReceiptProductConstructorParams {
                            form_descriptor: expected_receipt_form,
                            view,
                        },
                    )
                    .map_err(|err| {
                        OperatorEscalationError::new(OperatorEscalationErrorParams {
                            failure: OperatorEscalationTypedFailure::MemberSource {
                                disposition: OperatorEscalationDisposition::ValueRefusal,
                                source: Box::new(err),
                                member_identifier: Some(OperatorEscalationIdentifier::Ipc),
                            },
                            degraded_dependency: DegradedDependencyKind::LocalIpcChannel,
                            recovery_action: OperatorRecoveryAction::RunGuidedRepair,
                            idempotency_key: Some(payload.idempotency_key),
                            escalated_capability: Some(diag.failed_capability),
                        })
                    })?;
                    Ok(OperatorEscalationOutput {
                        acknowledgement_receipt,
                    })
                }
                OperatorEscalationInvocationEnvelope::ResumeByKey => {
                    let recorded_view = {
                        let guard = match self.recorded.lock() {
                            Ok(locked) => locked,
                            Err(poisoned) => poisoned.into_inner(),
                        };
                        guard.get(&payload.idempotency_key).copied()
                    };
                    match recorded_view {
                        Some(existing) => {
                            let view = OperatorEscalationReceiptView {
                                record_disposition: EscalationRecordDisposition::DeduplicatedReplay,
                                ..existing
                            };
                            let acknowledgement_receipt =
                                OperatorEscalationReceiptProduct::try_new(
                                    OperatorEscalationReceiptProductConstructorParams {
                                        form_descriptor: expected_receipt_form,
                                        view,
                                    },
                                )
                                .map_err(|err| {
                                    OperatorEscalationError::new(OperatorEscalationErrorParams {
                                        failure: OperatorEscalationTypedFailure::MemberSource {
                                            disposition:
                                                OperatorEscalationDisposition::ValueRefusal,
                                            source: Box::new(err),
                                            member_identifier: Some(
                                                OperatorEscalationIdentifier::Ipc,
                                            ),
                                        },
                                        degraded_dependency:
                                            DegradedDependencyKind::LocalIpcChannel,
                                        recovery_action: OperatorRecoveryAction::RunGuidedRepair,
                                        idempotency_key: Some(payload.idempotency_key),
                                        escalated_capability: Some(existing.failed_capability),
                                    })
                                })?;
                            Ok(OperatorEscalationOutput {
                                acknowledgement_receipt,
                            })
                        }
                        None => Err(OperatorEscalationError::new(
                            OperatorEscalationErrorParams {
                                failure: OperatorEscalationTypedFailure::LiveLeaseConflict {
                                    member_identifier: Some(OperatorEscalationIdentifier::Ipc),
                                },
                                degraded_dependency: DegradedDependencyKind::DurableStore,
                                recovery_action: OperatorRecoveryAction::RunGuidedRepair,
                                idempotency_key: Some(payload.idempotency_key),
                                escalated_capability: None,
                            },
                        )),
                    }
                }
            }
        })
    }

    fn reconcile_incident<'a>(
        &'a self,
        params: ReconcileIncidentParams,
        payload: ReconcileIncidentPayload,
    ) -> ReconcileIncidentFuture<'a> {
        Box::pin(async move {
            let expected_receipt_form = params.plan_params.expected_receipt_form();
            let existing = {
                let guard = match self.recorded.lock() {
                    Ok(locked) => locked,
                    Err(poisoned) => poisoned.into_inner(),
                };
                guard.get(&payload.idempotency_key).copied()
            };
            match existing {
                Some(view) => {
                    let receipt = OperatorEscalationReceiptProduct::try_new(
                        OperatorEscalationReceiptProductConstructorParams {
                            form_descriptor: expected_receipt_form,
                            view: OperatorEscalationReceiptView {
                                record_disposition: EscalationRecordDisposition::DeduplicatedReplay,
                                ..view
                            },
                        },
                    )
                    .map_err(|err| {
                        OperatorEscalationError::new(OperatorEscalationErrorParams {
                            failure: OperatorEscalationTypedFailure::MemberSource {
                                disposition: OperatorEscalationDisposition::ValueRefusal,
                                source: Box::new(err),
                                member_identifier: Some(OperatorEscalationIdentifier::Ipc),
                            },
                            degraded_dependency: DegradedDependencyKind::LocalIpcChannel,
                            recovery_action: OperatorRecoveryAction::RunGuidedRepair,
                            idempotency_key: Some(payload.idempotency_key),
                            escalated_capability: Some(view.failed_capability),
                        })
                    })?;
                    Ok(ReconcileIncidentOutput {
                        recorded_receipt: Some(receipt),
                    })
                }
                None => Ok(ReconcileIncidentOutput {
                    recorded_receipt: None,
                }),
            }
        })
    }
}
