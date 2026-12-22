//! Internal production dispatch, pre-dispatch bound validation, post-invoke output-parity checking, and direct `tracing` instrumentation for [`super::call_identity_stage`].

use std::fmt::Write as _;
use std::sync::Arc;
use std::time::Instant;

use crate::declaration::{
    IdentityStageCallParams, IdentityStageFreshInput, IdentityStageInputSlot,
    IdentityStageInvocationEnvelope, IdentityStageOperationPlanParams, IdentityStageOutput,
    IdentityStagePayload, IdentityStagePortParams, IdentityStageUnconsumedInputs,
};
use crate::error::{
    IdentityStageError, IdentityStageFailedCapability, IdentityStagePostEffectMemberErrorParams,
    IdentityStagePostEffectMemberOutcome, IdentityStagePreEffectRefusalDetail,
    IdentityStagePreEffectRefusalParams, IdentityStageRefusalDetail,
    IdentityStageSettledRecoveryAction, IdentityStageUnconsumedInputForm,
};
use crate::port::{IIdentityStagePort, IdentityStageCallFuture, IdentityStageCallReturn};

use super::interface::{IdentityStageCallDeps, IdentityStageCallOutputMismatchError};

fn encode_lower_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &byte in bytes {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn elapsed_micros_u64(started_at: Instant) -> u64 {
    u64::try_from(started_at.elapsed().as_micros()).unwrap_or(u64::MAX)
}

fn unconsumed_input_form_label(form: IdentityStageUnconsumedInputForm) -> &'static str {
    match form {
        IdentityStageUnconsumedInputForm::None => "none",
        IdentityStageUnconsumedInputForm::SignedIntent(_) => "signed_intent",
        IdentityStageUnconsumedInputForm::PairwisePairing { .. } => "pairwise_pairing",
    }
}

fn emit_error_outcome(span: &tracing::Span, started_at: Instant, err: &IdentityStageError) {
    let duration_micros = elapsed_micros_u64(started_at);
    let refusal_detail_kind = err
        .refusal_detail()
        .map_or("none", |detail| detail.kind().name());
    let unconsumed_input_form = unconsumed_input_form_label(err.unconsumed_input_form());
    span.in_scope(|| {
        tracing::warn!(
            duration_micros,
            disposition = err.disposition().name(),
            failed_capability = err.failed_capability().name(),
            recovery_action = err.recovery_action().name(),
            refusal_detail_kind,
            has_member_source = err.has_member_source(),
            unconsumed_input_form,
            "identity_stage_call_error"
        );
    });
}

fn emit_success_outcome(
    span: &tracing::Span,
    started_at: Instant,
    member_id: &'static str,
    output: &IdentityStageOutput,
) {
    let duration_micros = elapsed_micros_u64(started_at);
    let output_form = output.form_descriptor();
    let bundle = output.output_form_bundle();
    span.in_scope(|| {
        tracing::info!(
            duration_micros,
            operation = bundle.operation_kind().name(),
            output_form = output_form.name(),
            principal_form = bundle.principal_form().name(),
            member_id,
            "identity_stage_call_success"
        );
    });
}

fn check_fresh_plan_bounds(
    span: &tracing::Span,
    params: &IdentityStageCallParams,
    input: &IdentityStageFreshInput,
) -> Option<IdentityStageInputSlot> {
    match (params.plan_params.operation_params(), input) {
        (
            IdentityStageOperationPlanParams::PurgeRevokedDeviceLocalState(purge_params),
            IdentityStageFreshInput::PurgeRevokedDeviceLocalState(purge_input),
        ) => {
            if purge_input.revocation_view_age_seconds() > purge_params.max_view_age_seconds {
                span.in_scope(|| {
                    tracing::warn!(
                        setting = "max_view_age_seconds",
                        actual_seconds = purge_input.revocation_view_age_seconds(),
                        max_seconds = purge_params.max_view_age_seconds,
                        "identity_stage_call_bound_refusal"
                    );
                });
                return Some(IdentityStageInputSlot::RevocationStateView);
            }
            None
        }
        (
            IdentityStageOperationPlanParams::UpgradeCustodyInPlace(upgrade_params),
            IdentityStageFreshInput::UpgradeCustodyInPlace(upgrade_input),
        ) => {
            if upgrade_input.previous_adapter_version() >= upgrade_params.target_adapter_version {
                span.in_scope(|| {
                    tracing::warn!(
                        setting = "target_adapter_version",
                        previous_adapter_version = upgrade_input.previous_adapter_version(),
                        target_adapter_version = upgrade_params.target_adapter_version,
                        "identity_stage_call_bound_refusal"
                    );
                });
                return Some(IdentityStageInputSlot::CustodySecret);
            }
            None
        }
        (
            IdentityStageOperationPlanParams::BindIdentity(_)
            | IdentityStageOperationPlanParams::RegisterEnvelopeKeys(_)
            | IdentityStageOperationPlanParams::RotatePqKeyCommitment(_)
            | IdentityStageOperationPlanParams::CoordinateQ17gPairing(_)
            | IdentityStageOperationPlanParams::AdmitDevice(_)
            | IdentityStageOperationPlanParams::RescopeDevice(_)
            | IdentityStageOperationPlanParams::RevokeDevice(_)
            | IdentityStageOperationPlanParams::PurgeRevokedDeviceLocalState(_)
            | IdentityStageOperationPlanParams::UpgradeCustodyInPlace(_)
            | IdentityStageOperationPlanParams::RecoverIdentity(_)
            | IdentityStageOperationPlanParams::RotateAuthority(_),
            _,
        ) => None,
    }
}

fn verify_post_invoke_output_parity(
    params: &IdentityStageCallParams,
    output: &IdentityStageOutput,
) -> Result<(), IdentityStageCallOutputMismatchError> {
    let expected_operation = params.plan_params.operation_kind();
    let actual_output_form = output.form_descriptor();
    if actual_output_form.operation_kind() != expected_operation {
        return Err(IdentityStageCallOutputMismatchError::DescriptorOperation {
            expected_operation,
            actual_output_form,
        });
    }
    let bundle = output.output_form_bundle();
    let actual_bundle_operation = bundle.operation_kind();
    if actual_bundle_operation != expected_operation {
        return Err(IdentityStageCallOutputMismatchError::BundleOperation {
            expected_operation,
            actual_bundle_operation,
        });
    }
    let expected_principal_form = params.plan_params.expected_principal_form();
    let actual_principal_form = bundle.principal_form();
    if actual_principal_form != expected_principal_form {
        return Err(IdentityStageCallOutputMismatchError::PrincipalForm {
            expected_principal_form,
            actual_principal_form,
        });
    }
    Ok(())
}

pub(super) fn execute_call_identity_stage<'a>(
    deps: &'a IdentityStageCallDeps,
    params: IdentityStageCallParams,
    payload: IdentityStagePayload,
) -> IdentityStageCallFuture<'a> {
    let started_at = Instant::now();
    let envelope_kind = match &payload.envelope {
        IdentityStageInvocationEnvelope::Fresh(_) => "fresh",
        IdentityStageInvocationEnvelope::ResumeByKey => "resume_by_key",
    };
    let correlation_id = encode_lower_hex(payload.idempotency_key.correlation_id());
    let stage_identity_digest = encode_lower_hex(payload.idempotency_key.stage_identity_digest());
    let member_id = params.identifier.name();
    let span = tracing::info_span!(
        "identity_stage_call",
        execution_scope_kind = payload.idempotency_key.execution_scope_kind().name(),
        correlation_id = %correlation_id,
        issued_at_unix_millis = payload.idempotency_key.issued_at_unix_millis(),
        stage_identity_digest = %stage_identity_digest,
        operation = params.plan_params.operation_kind().name(),
        chain_forms = params.plan_params.chain_forms().name(),
        envelope_kind,
        member_id,
    );

    let Some(member_arc): Option<Arc<dyn IIdentityStagePort>> =
        deps.members.get(&params.identifier).cloned()
    else {
        let unconsumed_inputs = match payload.envelope {
            IdentityStageInvocationEnvelope::Fresh(input) => {
                input.into_unconsumed_single_use_inputs()
            }
            IdentityStageInvocationEnvelope::ResumeByKey => IdentityStageUnconsumedInputs::None,
        };
        let err = IdentityStageError::pre_effect_refusal(IdentityStagePreEffectRefusalParams {
            detail: IdentityStagePreEffectRefusalDetail::UnselectedIdentifier {
                identifier: params.identifier,
            },
            unconsumed_inputs,
        });
        emit_error_outcome(&span, started_at, &err);
        return Box::pin(async move { Err(err) });
    };

    if let IdentityStageInvocationEnvelope::Fresh(ref input) = payload.envelope {
        let expected_operation = params.plan_params.operation_kind();
        if input.operation_kind() != expected_operation {
            let unconsumed_inputs = match payload.envelope {
                IdentityStageInvocationEnvelope::Fresh(boxed_input) => {
                    boxed_input.into_unconsumed_single_use_inputs()
                }
                IdentityStageInvocationEnvelope::ResumeByKey => IdentityStageUnconsumedInputs::None,
            };
            let err = IdentityStageError::pre_effect_refusal(IdentityStagePreEffectRefusalParams {
                detail: IdentityStagePreEffectRefusalDetail::ReceiptFormRefusal {
                    operation: expected_operation,
                    expected_slot: IdentityStageInputSlot::Principal,
                },
                unconsumed_inputs,
            });
            emit_error_outcome(&span, started_at, &err);
            return Box::pin(async move { Err(err) });
        }
        if let Some(expected_slot) = check_fresh_plan_bounds(&span, &params, input) {
            drop(payload);
            let err = IdentityStageError::pre_effect_refusal(IdentityStagePreEffectRefusalParams {
                detail: IdentityStagePreEffectRefusalDetail::ReceiptFormRefusal {
                    operation: expected_operation,
                    expected_slot,
                },
                unconsumed_inputs: IdentityStageUnconsumedInputs::None,
            });
            emit_error_outcome(&span, started_at, &err);
            return Box::pin(async move { Err(err) });
        }
    }

    Box::pin(async move {
        let port_params = IdentityStagePortParams {
            plan_params: params.plan_params.clone(),
        };
        let outcome: IdentityStageCallReturn = member_arc.invoke(port_params, payload).await;
        match outcome {
            Ok(output) => match verify_post_invoke_output_parity(&params, &output) {
                Ok(()) => {
                    emit_success_outcome(&span, started_at, member_id, &output);
                    Ok(output)
                }
                Err(mismatch_error) => {
                    let err = IdentityStageError::from_post_effect_member_source(
                        IdentityStagePostEffectMemberErrorParams {
                            outcome: IdentityStagePostEffectMemberOutcome::SettledPostEffect {
                                recovery_action:
                                    IdentityStageSettledRecoveryAction::InspectSettledOutcomeAndReplan,
                            },
                            failed_capability: IdentityStageFailedCapability::from_operation_kind(
                                params.plan_params.operation_kind(),
                            ),
                            member_source: Box::new(mismatch_error),
                        },
                    );
                    emit_error_outcome(&span, started_at, &err);
                    Err(err)
                }
            },
            Err(err) => {
                if err.refusal_detail() == Some(&IdentityStageRefusalDetail::LiveLeaseConflict) {
                    span.in_scope(|| {
                        tracing::warn!(
                            member_id,
                            disposition = err.disposition().name(),
                            "identity_stage_call_live_lease_conflict"
                        );
                    });
                }
                emit_error_outcome(&span, started_at, &err);
                Err(err)
            }
        }
    })
}
