//! Production [`super::call_custody`] dispatch, pre-invoke and post-invoke boundary verification, and direct workspace instrumentation for [`super`].

use std::time::Instant;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, IdempotencyScopeKind,
};
use tracing::{Instrument, info, info_span, warn};

use crate::acceptance::{
    CustodyAcceptanceDeps, CustodyAcceptanceParams, CustodyAcceptancePayload, accept_custody,
};
use crate::declaration::{
    CustodyIdentifier, CustodyMemberDeclaration, CustodyOperationEffectProfile,
    CustodyOperationKind, CustodyOutputFormDescriptor, CustodyOutputSlot, CustodyStagePlanParams,
};
use crate::error::{
    CustodyError, CustodyErrorInfallibleParams, CustodyErrorSpec, CustodyRefusalDetail,
    CustodyRefusalDetailKind, CustodyRefusalDetailNarrowing, CustodyRefusedSlot,
    CustodyUnconsumedInputs, CustodyUnconsumedInputsInfallibleParams, CustodyUnconsumedSlotSet,
    PostCustodyDisposition, PreCustodyDisposition, PreCustodyRefusalDetail,
};
use crate::port::{
    CustodyCallFuture, CustodyInputFormProjectionParams, CustodyInvocationEnvelope,
    CustodyOutputFormProjectionParams, CustodyPortParams,
};

use super::dispatch_mapping::{
    FormatRefusalDetail, encode_lower_hex, extract_acceptance_observations, leading_input_slot,
    map_acceptance_refusal,
};
use super::interface::{CustodyCallDeps, CustodyCallParams, CustodyCallPayload};

fn elapsed_duration_micros(started_at: Instant) -> u64 {
    u64::try_from(started_at.elapsed().as_micros()).unwrap_or(u64::MAX)
}

fn emit_error_outcome(err: &CustodyError, started_at: Instant, message: &'static str) {
    warn!(
        duration_micros = elapsed_duration_micros(started_at),
        disposition = err.disposition().name(),
        refusal_detail_kind = err
            .refusal_detail_kind()
            .map_or("member_source", CustodyRefusalDetailKind::name),
        refusal_detail = %FormatRefusalDetail(err.refusal_detail()),
        failed_capability = err.failed_capability().name(),
        recovery_action = err.recovery_action().name(),
        "{message}"
    );
}

const fn leading_output_slot(operation_kind: CustodyOperationKind) -> CustodyOutputSlot {
    match operation_kind.emitted_output_slots().first() {
        Some(&slot) => slot,
        None => CustodyOutputSlot::BlobHeader,
    }
}

fn empty_unconsumed_inputs() -> CustodyUnconsumedInputs {
    CustodyUnconsumedInputs::new(CustodyUnconsumedInputsInfallibleParams {
        slots: CustodyUnconsumedSlotSet::Empty,
    })
}

fn pre_custody_value_refusal(
    identifier: CustodyIdentifier,
    operation_kind: CustodyOperationKind,
    detail: PreCustodyRefusalDetail,
    unconsumed_inputs: CustodyUnconsumedInputs,
) -> CustodyError {
    CustodyError::new(CustodyErrorInfallibleParams {
        member_identifier: Some(identifier),
        operation_kind: Some(operation_kind),
        spec: CustodyErrorSpec::PreCustodyRefusal {
            disposition: PreCustodyDisposition::ValueRefusal,
            detail,
            unconsumed_inputs,
        },
    })
}

fn post_invoke_output_refusal(
    identifier: CustodyIdentifier,
    operation_kind: CustodyOperationKind,
    detail: CustodyRefusalDetail,
) -> CustodyError {
    let spec = match operation_kind.effect_profile() {
        CustodyOperationEffectProfile::ReadOnlyNoIrreversibleEffect => {
            match detail.into_narrowing() {
                CustodyRefusalDetailNarrowing::PreCustody(pre_detail) => {
                    CustodyErrorSpec::PreCustodyRefusal {
                        disposition: PreCustodyDisposition::ValueRefusal,
                        detail: pre_detail,
                        unconsumed_inputs: empty_unconsumed_inputs(),
                    }
                }
                CustodyRefusalDetailNarrowing::ReplayOrClaim(replay_detail) => {
                    CustodyErrorSpec::ReplayOrClaimRefusal {
                        disposition: PreCustodyDisposition::ValueRefusal,
                        detail: replay_detail,
                    }
                }
            }
        }
        CustodyOperationEffectProfile::IrreversibleCompensable { .. }
        | CustodyOperationEffectProfile::IrreversibleResumable => match detail.into_narrowing() {
            CustodyRefusalDetailNarrowing::PreCustody(pre_detail) => {
                CustodyErrorSpec::PostCustodyRefusal {
                    disposition: PostCustodyDisposition::SettledPostEffect,
                    detail: pre_detail,
                }
            }
            CustodyRefusalDetailNarrowing::ReplayOrClaim(_) => {
                CustodyErrorSpec::PostCustodyRefusal {
                    disposition: PostCustodyDisposition::SettledPostEffect,
                    detail: PreCustodyRefusalDetail::ReceiptFormRefusal {
                        refused_slot: CustodyRefusedSlot::Output(leading_output_slot(
                            operation_kind,
                        )),
                        operation_kind,
                    },
                }
            }
        },
    };
    CustodyError::new(CustodyErrorInfallibleParams {
        member_identifier: Some(identifier),
        operation_kind: Some(operation_kind),
        spec,
    })
}

fn is_idempotency_key_scope_valid(
    plan_params: CustodyStagePlanParams,
    observed_scope: IdempotencyScopeKind,
) -> bool {
    match plan_params.execution_scope() {
        Some(expected_scope) => observed_scope == expected_scope.into_scope_kind(),
        None => match observed_scope {
            IdempotencyScopeKind::SagaRun
            | IdempotencyScopeKind::SagaCompensation
            | IdempotencyScopeKind::SagaFinalizer => false,
            IdempotencyScopeKind::StageExecution | IdempotencyScopeKind::InnerFamilyCall => true,
        },
    }
}

fn validate_resume_plan_against_declaration(
    declaration: &CustodyMemberDeclaration,
    plan_params: CustodyStagePlanParams,
) -> Result<(), Box<PreCustodyRefusalDetail>> {
    let op = plan_params.operation_kind();
    let role = plan_params.device_role();
    let admitted = declaration.supported_operations().contains(&op)
        && declaration.supported_device_roles().contains(&role)
        && declaration
            .supported_wrapping_protections()
            .contains(&plan_params.wrapping_key_protection())
        && declaration
            .supported_kdf_profiles()
            .contains(&plan_params.kdf_profile())
        && declaration
            .supported_user_presence_modes()
            .contains(&plan_params.user_presence_mode())
        && !(declaration
            .crash_repetition_behavior()
            .requires_explicit_plan_repetition_admission()
            && !plan_params.admits_crash_repetition());
    if !admitted {
        return Err(Box::new(PreCustodyRefusalDetail::ReceiptFormRefusal {
            refused_slot: CustodyRefusedSlot::Input(leading_input_slot(op)),
            operation_kind: op,
        }));
    }
    Ok(())
}

pub(super) fn call_custody_impl<'a>(
    deps: &'a CustodyCallDeps,
    params: CustodyCallParams,
    payload: CustodyCallPayload,
) -> CustodyCallFuture<'a> {
    let identifier = params.identifier;
    let plan_params = params.plan_params;
    let operation_kind = plan_params.operation_kind();
    let device_role = plan_params.device_role();
    let is_resume_by_key = payload.is_resume_by_key();
    let run_key = encode_lower_hex(payload.idempotency_key.correlation_id());
    let stage_identifier = encode_lower_hex(payload.idempotency_key.stage_identity_digest());

    let span = info_span!(
        "custody_port.call_custody",
        run_key = %run_key,
        stage_identifier = %stage_identifier,
        member_identifier = identifier.name(),
        identifier = identifier.name(),
        operation_kind = operation_kind.name(),
        device_role = device_role.name(),
        is_resume_by_key,
    );

    Box::pin(
        async move {
            let started_at = Instant::now();
            let Some(member) = deps.members.get(&identifier) else {
                let err = pre_custody_value_refusal(
                    identifier,
                    operation_kind,
                    PreCustodyRefusalDetail::UnselectedIdentifier { identifier },
                    payload.into_unconsumed_inputs(),
                );
                emit_error_outcome(
                    &err,
                    started_at,
                    "custody call refused unregistered member identifier",
                );
                return Err(err);
            };
            if member.declaration.identifier() != identifier {
                let err = pre_custody_value_refusal(
                    identifier,
                    operation_kind,
                    PreCustodyRefusalDetail::UnselectedIdentifier { identifier },
                    payload.into_unconsumed_inputs(),
                );
                emit_error_outcome(
                    &err,
                    started_at,
                    "custody call refused miskeyed member declaration",
                );
                return Err(err);
            }

            let idempotency_key = payload.idempotency_key;
            if !is_idempotency_key_scope_valid(plan_params, idempotency_key.scope_kind()) {
                let err = pre_custody_value_refusal(
                    identifier,
                    operation_kind,
                    PreCustodyRefusalDetail::InvalidExecutionIdempotencyKey {
                        key: idempotency_key,
                    },
                    payload.into_unconsumed_inputs(),
                );
                emit_error_outcome(
                    &err,
                    started_at,
                    "custody call refused invalid execution idempotency key scope",
                );
                return Err(err);
            }

            let expected_output_form: Option<CustodyOutputFormDescriptor> = match &payload.envelope
            {
                CustodyInvocationEnvelope::ResumeByKey => {
                    if operation_kind.effect_profile()
                        == CustodyOperationEffectProfile::ReadOnlyNoIrreversibleEffect
                    {
                        let err = pre_custody_value_refusal(
                            identifier,
                            operation_kind,
                            PreCustodyRefusalDetail::MissingInFlightResumeRecord {
                                key: idempotency_key,
                            },
                            empty_unconsumed_inputs(),
                        );
                        emit_error_outcome(
                            &err,
                            started_at,
                            "custody call refused ResumeByKey on read-only operation",
                        );
                        return Err(err);
                    }
                    if let Err(detail) =
                        validate_resume_plan_against_declaration(&member.declaration, plan_params)
                    {
                        let err = pre_custody_value_refusal(
                            identifier,
                            operation_kind,
                            *detail,
                            empty_unconsumed_inputs(),
                        );
                        emit_error_outcome(
                            &err,
                            started_at,
                            "custody call refused ResumeByKey plan unaccepted by member declaration",
                        );
                        return Err(err);
                    }
                    None
                }
                CustodyInvocationEnvelope::Fresh(input) => {
                    let input_form = match input
                        .project_input_form(CustodyInputFormProjectionParams { plan_params })
                    {
                        Ok(form) => form,
                        Err(boxed_detail) => {
                            let pre_detail = match (*boxed_detail).into_narrowing() {
                                CustodyRefusalDetailNarrowing::PreCustody(detail) => detail,
                                CustodyRefusalDetailNarrowing::ReplayOrClaim(_) => {
                                    PreCustodyRefusalDetail::ReceiptFormRefusal {
                                        refused_slot: CustodyRefusedSlot::Input(
                                            leading_input_slot(operation_kind),
                                        ),
                                        operation_kind,
                                    }
                                }
                            };
                            let err = pre_custody_value_refusal(
                                identifier,
                                operation_kind,
                                pre_detail,
                                payload.into_unconsumed_inputs(),
                            );
                            emit_error_outcome(
                                &err,
                                started_at,
                                "custody call refused fresh input during form projection",
                            );
                            return Err(err);
                        }
                    };

                    let observations = extract_acceptance_observations(input);
                    let observed_key_scope = plan_params
                        .execution_scope()
                        .map(|_: ExecutionIdempotencyScopeKind| idempotency_key.scope_kind());
                    let acceptance_payload = CustodyAcceptancePayload {
                        input_form,
                        observed_key_scope,
                        secret_slot_forms: observations.secret_slot_forms,
                        single_use_issuance_form: observations.single_use_issuance_form,
                        envelope_secret_key_forms: observations.envelope_secret_key_forms,
                    };
                    match accept_custody(
                        &CustodyAcceptanceDeps,
                        CustodyAcceptanceParams {
                            declaration: member.declaration.clone(),
                            plan_params,
                        },
                        acceptance_payload,
                    ) {
                        Ok(output_form) => Some(output_form),
                        Err(refusal) => {
                            let detail =
                                map_acceptance_refusal(refusal, idempotency_key, operation_kind);
                            let err = pre_custody_value_refusal(
                                identifier,
                                operation_kind,
                                detail,
                                payload.into_unconsumed_inputs(),
                            );
                            emit_error_outcome(
                                &err,
                                started_at,
                                "custody call refused fresh input during receipt acceptance",
                            );
                            return Err(err);
                        }
                    }
                }
            };

            let port_outcome = member
                .port
                .invoke(
                    CustodyPortParams { plan_params },
                    payload.into_port_payload(),
                )
                .await;

            let output = match port_outcome {
                Ok(output) => output,
                Err(port_err) => {
                    emit_error_outcome(&port_err, started_at, "custody call propagated port error");
                    return Err(port_err);
                }
            };

            let actual_output_form = match output
                .project_output_form(CustodyOutputFormProjectionParams { plan_params })
            {
                Ok(form) => form,
                Err(boxed_detail) => {
                    let err = post_invoke_output_refusal(identifier, operation_kind, *boxed_detail);
                    emit_error_outcome(&err, started_at, "custody call refused malformed port output");
                    return Err(err);
                }
            };

            let output_matches = match expected_output_form {
                Some(ref expected) => actual_output_form == *expected,
                None => {
                    actual_output_form.operation_kind() == operation_kind
                        && actual_output_form
                            .emitted_blob_version()
                            .is_none_or(|ver| ver == member.declaration.emitted_blob_version())
                }
            };

            if !output_matches {
                let err = post_invoke_output_refusal(
                    identifier,
                    operation_kind,
                    CustodyRefusalDetail::ReceiptFormRefusal {
                        refused_slot: CustodyRefusedSlot::Output(leading_output_slot(
                            operation_kind,
                        )),
                        operation_kind,
                    },
                );
                emit_error_outcome(
                    &err,
                    started_at,
                    "custody call refused mismatched port output form",
                );
                return Err(err);
            }

            info!(
                duration_micros = elapsed_duration_micros(started_at),
                operation_kind = operation_kind.name(),
                device_role = device_role.name(),
                "custody call admitted verified output"
            );
            Ok(output)
        }
        .instrument(span),
    )
}
