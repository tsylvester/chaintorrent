//! Internal production dispatch, pre-dispatch bound validation, and post-invoke output-parity checking for [`super::call_identity_stage`].

use std::sync::Arc;

use crate::declaration::{
    IdentityStageCallParams, IdentityStageFreshInput, IdentityStageInputSlot,
    IdentityStageInvocationEnvelope, IdentityStageOperationPlanParams, IdentityStageOutput,
    IdentityStagePayload, IdentityStagePortParams, IdentityStageUnconsumedInputs,
};
use crate::error::{
    IdentityStageError, IdentityStageFailedCapability, IdentityStagePostEffectMemberErrorParams,
    IdentityStagePostEffectMemberOutcome, IdentityStagePreEffectRefusalDetail,
    IdentityStagePreEffectRefusalParams, IdentityStageSettledRecoveryAction,
};
use crate::port::{IIdentityStagePort, IdentityStageCallFuture, IdentityStageCallReturn};

use super::interface::{IdentityStageCallDeps, IdentityStageCallOutputMismatchError};

fn check_fresh_plan_bounds(
    params: &IdentityStageCallParams,
    input: &IdentityStageFreshInput,
) -> Option<IdentityStageInputSlot> {
    match (params.plan_params.operation_params(), input) {
        (
            IdentityStageOperationPlanParams::PurgeRevokedDeviceLocalState(purge_params),
            IdentityStageFreshInput::PurgeRevokedDeviceLocalState(purge_input),
        ) => {
            if purge_input.revocation_view_age_seconds() > purge_params.max_view_age_seconds {
                return Some(IdentityStageInputSlot::RevocationStateView);
            }
            None
        }
        (
            IdentityStageOperationPlanParams::UpgradeCustodyInPlace(upgrade_params),
            IdentityStageFreshInput::UpgradeCustodyInPlace(upgrade_input),
        ) => {
            if upgrade_input.previous_adapter_version() >= upgrade_params.target_adapter_version {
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
            return Box::pin(async move { Err(err) });
        }
        if let Some(expected_slot) = check_fresh_plan_bounds(&params, input) {
            drop(payload);
            let err = IdentityStageError::pre_effect_refusal(IdentityStagePreEffectRefusalParams {
                detail: IdentityStagePreEffectRefusalDetail::ReceiptFormRefusal {
                    operation: expected_operation,
                    expected_slot,
                },
                unconsumed_inputs: IdentityStageUnconsumedInputs::None,
            });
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
                Ok(()) => Ok(output),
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
                    Err(err)
                }
            },
            Err(err) => Err(err),
        }
    })
}
