//! Pre-store baseline stage composition acceptance and retry-alert slot/decode/projection/digest validation for [`super::reconcile_operator_escalation`].

use boundary_wrappers::idempotency_primitives::{
    InputFingerprint, InputFingerprintConstructorParams, StageIdempotencyKey,
};
use protocol_products::deployment_identity::ProductKeyedDigestParams;

use crate::acceptance::{
    EscalationUpstreamDescriptorBindings, OperatorEscalationAcceptanceDeps,
    OperatorEscalationAcceptanceParams, OperatorEscalationAcceptancePayload,
    OperatorEscalationAcceptedForms, accept_operator_escalation,
};
use crate::declaration::{
    OperatorEscalationAlertProduct, OperatorEscalationAlertProductReceiptParams,
    OperatorEscalationFinalityMode, OperatorEscalationInputSlot,
};
use crate::error::{
    OperatorEscalationDisposition, OperatorEscalationError, OperatorEscalationErrorParams,
    OperatorEscalationTypedFailure,
};

use super::descriptor_projection::{
    empty_upstream_bindings, merge_upstream_bindings, project_bindings_from_alert_view,
};
use super::interface::{
    EscalationDigestKeyMaterial, OperatorEscalationReconcileErrorReturn,
    OperatorEscalationReconcileMember, OperatorEscalationReconcileParams,
    OperatorEscalationReconcileProtocolError,
};
use super::interface_outcomes::{
    InternalAcceptedFormsReturn, InternalValidatedRetryAlertReturn, ValidatedRetryAlert,
};

pub(super) fn run_stage_acceptance(
    member: &OperatorEscalationReconcileMember,
    params: &OperatorEscalationReconcileParams,
    upstream_descriptors: Option<EscalationUpstreamDescriptorBindings>,
    single_stage_key: Option<StageIdempotencyKey>,
) -> InternalAcceptedFormsReturn {
    let target_upstream_descriptors = match single_stage_key {
        Some(stage_key) => {
            let mut key_only = empty_upstream_bindings();
            key_only.key_scope_kind = Some(stage_key.scope_kind());
            let merged =
                merge_upstream_bindings(upstream_descriptors, key_only).map_err(|field_name| {
                    Box::new(OperatorEscalationReconcileErrorReturn::Protocol(
                        OperatorEscalationReconcileProtocolError::ConflictingUpstreamDescriptors {
                            field_name,
                        },
                    ))
                })?;
            Some(merged)
        }
        None => upstream_descriptors,
    };

    accept_operator_escalation(
        &OperatorEscalationAcceptanceDeps,
        OperatorEscalationAcceptanceParams {
            declaration: member.declaration.clone(),
            plan_params: params.escalation_plan_params,
            stage_expected_finality: OperatorEscalationFinalityMode::Resumable,
            finality_order_context: params.finality_order_context,
            repetition_policy: params.repetition_policy,
        },
        OperatorEscalationAcceptancePayload {
            incident_alert_form: params.escalation_plan_params.expected_alert_form(),
            upstream_descriptors: target_upstream_descriptors,
        },
    )
    .map_err(|err| Box::new(OperatorEscalationReconcileErrorReturn::Composition(err)))
}

pub(super) struct RetryAlertValidationInput<'a> {
    pub(super) target_stage_key: StageIdempotencyKey,
    pub(super) expected_fingerprint: Option<InputFingerprint>,
    pub(super) alert_product: OperatorEscalationAlertProduct,
    pub(super) caller_upstream_descriptors: Option<EscalationUpstreamDescriptorBindings>,
    pub(super) digest_witness: Option<&'a EscalationDigestKeyMaterial>,
}

pub(super) fn validate_retry_alert(
    member: &OperatorEscalationReconcileMember,
    params: &OperatorEscalationReconcileParams,
    accepted_forms: OperatorEscalationAcceptedForms,
    input: RetryAlertValidationInput<'_>,
) -> InternalValidatedRetryAlertReturn {
    let received_form = input.alert_product.form_descriptor();
    let slot_check = accept_operator_escalation(
        &OperatorEscalationAcceptanceDeps,
        OperatorEscalationAcceptanceParams {
            declaration: member.declaration.clone(),
            plan_params: params.escalation_plan_params,
            stage_expected_finality: OperatorEscalationFinalityMode::Resumable,
            finality_order_context: params.finality_order_context,
            repetition_policy: params.repetition_policy,
        },
        OperatorEscalationAcceptancePayload {
            incident_alert_form: received_form,
            upstream_descriptors: None,
        },
    );
    if slot_check.is_err() {
        let error = OperatorEscalationError::new(OperatorEscalationErrorParams {
            failure: OperatorEscalationTypedFailure::ReceiptFormRefusal {
                expected_slot: OperatorEscalationInputSlot::IncidentAlert,
                received_form,
                member_identifier: Some(params.escalation_identifier),
            },
            degraded_dependency: params.degraded_dependency,
            recovery_action: params.recovery_action,
            idempotency_key: Some(input.target_stage_key),
            escalated_capability: None,
        });
        return Err(Box::new(
            OperatorEscalationReconcileErrorReturn::OperatorEscalation(Box::new(error)),
        ));
    }

    let alert_view = input
        .alert_product
        .decode_receipt(OperatorEscalationAlertProductReceiptParams {
            accepted_form: accepted_forms.accepted_alert_form,
        })
        .map_err(|decode_error| {
            let error = OperatorEscalationError::new(OperatorEscalationErrorParams {
                failure: OperatorEscalationTypedFailure::MemberSource {
                    disposition: OperatorEscalationDisposition::ValueRefusal,
                    source: Box::new(decode_error),
                    member_identifier: Some(params.escalation_identifier),
                },
                degraded_dependency: params.degraded_dependency,
                recovery_action: params.recovery_action,
                idempotency_key: Some(input.target_stage_key),
                escalated_capability: None,
            });
            Box::new(OperatorEscalationReconcileErrorReturn::OperatorEscalation(
                Box::new(error),
            ))
        })?;

    let projected = project_bindings_from_alert_view(&alert_view);
    let merged = merge_upstream_bindings(input.caller_upstream_descriptors, projected).map_err(
        |field_name| {
            Box::new(OperatorEscalationReconcileErrorReturn::Protocol(
                OperatorEscalationReconcileProtocolError::ConflictingUpstreamDescriptors {
                    field_name,
                },
            ))
        },
    )?;
    let _ = accept_operator_escalation(
        &OperatorEscalationAcceptanceDeps,
        OperatorEscalationAcceptanceParams {
            declaration: member.declaration.clone(),
            plan_params: params.escalation_plan_params,
            stage_expected_finality: OperatorEscalationFinalityMode::Resumable,
            finality_order_context: params.finality_order_context,
            repetition_policy: params.repetition_policy,
        },
        OperatorEscalationAcceptancePayload {
            incident_alert_form: accepted_forms.accepted_alert_form,
            upstream_descriptors: Some(merged),
        },
    )
    .map_err(|err| Box::new(OperatorEscalationReconcileErrorReturn::Composition(err)))?;

    let alert_key = alert_view.diagnostic().idempotency_key;
    if alert_key != input.target_stage_key {
        return Err(Box::new(OperatorEscalationReconcileErrorReturn::Protocol(
            OperatorEscalationReconcileProtocolError::AlertStageKeyMismatch {
                expected_key: input.target_stage_key,
                alert_key,
            },
        )));
    }

    let computed_fingerprint = match input.digest_witness {
        Some(witness) => {
            let digest = input
                .alert_product
                .keyed_digest(ProductKeyedDigestParams {
                    secret: &witness.key_secret,
                    digest_key: &witness.digest_key,
                    context: &witness.transcript_context,
                })
                .map_err(|err| {
                    Box::new(OperatorEscalationReconcileErrorReturn::Protocol(
                        OperatorEscalationReconcileProtocolError::AlertDigestCalculation(err),
                    ))
                })?;
            let fp = InputFingerprint::try_new(InputFingerprintConstructorParams { digest })
                .map_err(|err| {
                    Box::new(OperatorEscalationReconcileErrorReturn::Protocol(
                        OperatorEscalationReconcileProtocolError::IdempotencyPrimitive(err),
                    ))
                })?;
            if let Some(expected_fp) = input.expected_fingerprint
                && fp != expected_fp
            {
                return Err(Box::new(OperatorEscalationReconcileErrorReturn::Protocol(
                    OperatorEscalationReconcileProtocolError::AlertDigestFingerprintMismatch {
                        expected_fingerprint: expected_fp,
                        computed_fingerprint: fp,
                    },
                )));
            }
            Some(fp)
        }
        None => None,
    };

    Ok(ValidatedRetryAlert {
        alert_product: input.alert_product,
        computed_fingerprint,
    })
}
