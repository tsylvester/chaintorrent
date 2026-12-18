//! Reusable `test-support` owned-object `Overrides` and `build_*` builders for [`super`] boundary input, output, parameter, payload, and reconciliation-output structs.

use boundary_wrappers::idempotency_primitives::{
    FencingToken, FencingTokenConstructorParamsOverrides, IdempotencyScopeKind, InputFingerprint,
    InputFingerprintConstructorParamsOverrides, StageIdempotencyKey,
    StageIdempotencyKeyConstructorParamsOverrides, build_fencing_token, build_input_fingerprint,
    build_stage_idempotency_key,
};

use crate::declaration::{
    EscalatedDurableJobState, EscalationDiagnosticContextOverrides,
    HostCompensationAlertViewOverrides, HostUnresolvableLeaseAlertViewOverrides,
    OperatorEscalationAlertFormDescriptor, OperatorEscalationAlertProduct,
    OperatorEscalationAlertProductConstructorParamsOverrides, OperatorEscalationAlertView,
    OperatorEscalationPlanParams, OperatorEscalationPlanParamsOverrides,
    OperatorEscalationReceiptProduct, OperatorEscalationReceiptProductConstructorParamsOverrides,
    build_escalation_diagnostic_context, build_host_compensation_alert_view,
    build_host_unresolvable_lease_alert_view, build_operator_escalation_alert_product,
    build_operator_escalation_plan_params, build_operator_escalation_receipt_product,
};

use super::interface::{
    EscalateIncidentParams, EscalateIncidentPayload, OperatorEscalationInput,
    OperatorEscalationInvocationEnvelope, OperatorEscalationOutput, ReconcileIncidentOutput,
    ReconcileIncidentParams, ReconcileIncidentPayload,
};

const DEFAULT_ESCALATED_AT_UNIX_MILLIS: u64 = 1_700_000_005_000;

fn build_aligned_default_alert_product(
    idempotency_key: StageIdempotencyKey,
    fencing_token: FencingToken,
    input_fingerprint: InputFingerprint,
) -> OperatorEscalationAlertProduct {
    let escalated_at_unix_millis = idempotency_key
        .issued_at_unix_millis()
        .max(DEFAULT_ESCALATED_AT_UNIX_MILLIS);
    match idempotency_key.scope_kind() {
        IdempotencyScopeKind::SagaRun
        | IdempotencyScopeKind::StageExecution
        | IdempotencyScopeKind::InnerFamilyCall
        | IdempotencyScopeKind::SagaFinalizer => {
            let diagnostic =
                build_escalation_diagnostic_context(EscalationDiagnosticContextOverrides {
                    idempotency_key: Some(idempotency_key),
                    fencing_token: Some(fencing_token),
                    input_fingerprint: Some(input_fingerprint),
                    escalated_at_unix_millis: Some(escalated_at_unix_millis),
                    ..EscalationDiagnosticContextOverrides::default()
                });
            build_operator_escalation_alert_product(
                OperatorEscalationAlertProductConstructorParamsOverrides {
                    form_descriptor: Some(
                        OperatorEscalationAlertFormDescriptor::HostProcessUnresolvableLease,
                    ),
                    view: Some(OperatorEscalationAlertView::HostProcessUnresolvableLease(
                        build_host_unresolvable_lease_alert_view(
                            HostUnresolvableLeaseAlertViewOverrides {
                                diagnostic: Some(diagnostic),
                            },
                        ),
                    )),
                },
            )
        }
        IdempotencyScopeKind::SagaCompensation => {
            let diagnostic =
                build_escalation_diagnostic_context(EscalationDiagnosticContextOverrides {
                    idempotency_key: Some(idempotency_key),
                    fencing_token: Some(fencing_token),
                    input_fingerprint: Some(input_fingerprint),
                    escalated_at_unix_millis: Some(escalated_at_unix_millis),
                    durable_job_state: Some(EscalatedDurableJobState::CompensationHalted),
                    ..EscalationDiagnosticContextOverrides::default()
                });
            build_operator_escalation_alert_product(
                OperatorEscalationAlertProductConstructorParamsOverrides {
                    form_descriptor: Some(
                        OperatorEscalationAlertFormDescriptor::HostProcessCompensationAlert,
                    ),
                    view: Some(OperatorEscalationAlertView::HostProcessCompensationAlert(
                        build_host_compensation_alert_view(HostCompensationAlertViewOverrides {
                            diagnostic: Some(diagnostic),
                            compensation_steps: None,
                        }),
                    )),
                },
            )
        }
    }
}

/// Optional field overrides for [`build_operator_escalation_input`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct OperatorEscalationInputOverrides {
    /// Optional replacement [`OperatorEscalationAlertProduct`] (`HostProcessUnresolvableLease` by default).
    pub incident_alert: Option<OperatorEscalationAlertProduct>,
}

/// Builds a valid [`OperatorEscalationInput`] defaulting `incident_alert` via [`build_operator_escalation_alert_product`].
#[must_use]
pub fn build_operator_escalation_input(
    overrides: OperatorEscalationInputOverrides,
) -> OperatorEscalationInput {
    OperatorEscalationInput {
        incident_alert: overrides.incident_alert.unwrap_or_else(|| {
            build_operator_escalation_alert_product(
                OperatorEscalationAlertProductConstructorParamsOverrides::default(),
            )
        }),
    }
}

/// Optional field overrides for [`build_operator_escalation_output`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct OperatorEscalationOutputOverrides {
    /// Optional replacement [`OperatorEscalationReceiptProduct`] (`HostUnresolvableLeaseRecorded` by default).
    pub acknowledgement_receipt: Option<OperatorEscalationReceiptProduct>,
}

/// Builds a valid [`OperatorEscalationOutput`] defaulting `acknowledgement_receipt` via [`build_operator_escalation_receipt_product`].
#[must_use]
pub fn build_operator_escalation_output(
    overrides: OperatorEscalationOutputOverrides,
) -> OperatorEscalationOutput {
    OperatorEscalationOutput {
        acknowledgement_receipt: overrides.acknowledgement_receipt.unwrap_or_else(|| {
            build_operator_escalation_receipt_product(
                OperatorEscalationReceiptProductConstructorParamsOverrides::default(),
            )
        }),
    }
}

/// Optional field overrides for [`build_escalate_incident_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EscalateIncidentParamsOverrides {
    /// Optional replacement [`OperatorEscalationPlanParams`] (`(UnresolvableLease, HostOnly)` by default).
    pub plan_params: Option<OperatorEscalationPlanParams>,
}

/// Builds valid [`EscalateIncidentParams`] defaulting `plan_params` via [`build_operator_escalation_plan_params`].
#[must_use]
pub fn build_escalate_incident_params(
    overrides: EscalateIncidentParamsOverrides,
) -> EscalateIncidentParams {
    EscalateIncidentParams {
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            build_operator_escalation_plan_params(OperatorEscalationPlanParamsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_escalate_incident_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct EscalateIncidentPayloadOverrides {
    /// Optional replacement [`StageIdempotencyKey`] (`StageExecution` default).
    pub idempotency_key: Option<StageIdempotencyKey>,
    /// Optional replacement [`OperatorEscalationInvocationEnvelope`] (`Fresh(build_operator_escalation_input(Default::default()))` by default).
    pub envelope: Option<OperatorEscalationInvocationEnvelope>,
}

/// Builds a valid [`EscalateIncidentPayload`] defaulting to a `StageExecution` key and a key-aligned `Fresh` host alert envelope.
#[must_use]
pub fn build_escalate_incident_payload(
    overrides: EscalateIncidentPayloadOverrides,
) -> EscalateIncidentPayload {
    let idempotency_key = overrides.idempotency_key.unwrap_or_else(|| {
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default())
    });
    let envelope = overrides.envelope.unwrap_or_else(|| {
        let default_token = build_fencing_token(FencingTokenConstructorParamsOverrides::default());
        let default_fingerprint =
            build_input_fingerprint(InputFingerprintConstructorParamsOverrides::default());
        OperatorEscalationInvocationEnvelope::Fresh(build_operator_escalation_input(
            OperatorEscalationInputOverrides {
                incident_alert: Some(build_aligned_default_alert_product(
                    idempotency_key,
                    default_token,
                    default_fingerprint,
                )),
            },
        ))
    });
    EscalateIncidentPayload {
        idempotency_key,
        envelope,
    }
}

/// Optional field overrides for [`build_reconcile_incident_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ReconcileIncidentParamsOverrides {
    /// Optional replacement [`OperatorEscalationPlanParams`] (`(UnresolvableLease, HostOnly)` by default).
    pub plan_params: Option<OperatorEscalationPlanParams>,
}

/// Builds valid [`ReconcileIncidentParams`] defaulting `plan_params` via [`build_operator_escalation_plan_params`].
#[must_use]
pub fn build_reconcile_incident_params(
    overrides: ReconcileIncidentParamsOverrides,
) -> ReconcileIncidentParams {
    ReconcileIncidentParams {
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            build_operator_escalation_plan_params(OperatorEscalationPlanParamsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_reconcile_incident_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct ReconcileIncidentPayloadOverrides {
    /// Optional replacement [`StageIdempotencyKey`] (`StageExecution` default).
    pub idempotency_key: Option<StageIdempotencyKey>,
    /// Optional replacement [`FencingToken`] (`sequence: 1` default).
    pub fencing_token: Option<FencingToken>,
    /// Optional replacement `expected_alert_fingerprint` ([`build_input_fingerprint`] default).
    pub expected_alert_fingerprint: Option<InputFingerprint>,
    /// Optional replacement `retry_alert` (`Some(build_operator_escalation_alert_product(Default::default()))` by default).
    pub retry_alert: Option<Option<OperatorEscalationAlertProduct>>,
}

/// Builds a valid [`ReconcileIncidentPayload`] with documented lease-fencing defaults and a context-aligned `retry_alert: Some(...)` unless overridden.
#[must_use]
pub fn build_reconcile_incident_payload(
    overrides: ReconcileIncidentPayloadOverrides,
) -> ReconcileIncidentPayload {
    let idempotency_key = overrides.idempotency_key.unwrap_or_else(|| {
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default())
    });
    let fencing_token = overrides
        .fencing_token
        .unwrap_or_else(|| build_fencing_token(FencingTokenConstructorParamsOverrides::default()));
    let expected_alert_fingerprint = overrides.expected_alert_fingerprint.unwrap_or_else(|| {
        build_input_fingerprint(InputFingerprintConstructorParamsOverrides::default())
    });
    let retry_alert = overrides.retry_alert.unwrap_or_else(|| {
        Some(build_aligned_default_alert_product(
            idempotency_key,
            fencing_token,
            expected_alert_fingerprint,
        ))
    });
    ReconcileIncidentPayload {
        idempotency_key,
        fencing_token,
        expected_alert_fingerprint,
        retry_alert,
    }
}

/// Optional field overrides for [`build_reconcile_incident_output`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct ReconcileIncidentOutputOverrides {
    /// Optional replacement `recorded_receipt` (`Some(build_operator_escalation_receipt_product(Default::default()))` by default).
    pub recorded_receipt: Option<Option<OperatorEscalationReceiptProduct>>,
}

/// Builds a valid [`ReconcileIncidentOutput`] defaulting `recorded_receipt` to `Some(...)` unless overridden.
#[must_use]
pub fn build_reconcile_incident_output(
    overrides: ReconcileIncidentOutputOverrides,
) -> ReconcileIncidentOutput {
    ReconcileIncidentOutput {
        recorded_receipt: overrides.recorded_receipt.unwrap_or_else(|| {
            Some(build_operator_escalation_receipt_product(
                OperatorEscalationReceiptProductConstructorParamsOverrides::default(),
            ))
        }),
    }
}
