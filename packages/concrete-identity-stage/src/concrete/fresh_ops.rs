//! `Fresh` invocation execution across all `11` `IdentityStageOperationKind`s for [`AccountLifecycleStage`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, FencingToken, InputFingerprint, StageIdempotencyKey,
};
use identity_stage_port::declaration::{
    BoundIdentityOutput, DeviceRegistryMutationOutput, IdentityLocalPurgeTarget,
    IdentityRecoveryMode, IdentityStageFreshInput, IdentityStageOperationKind,
    IdentityStageOperationPlanParams, IdentityStageOutput, IdentityStageOutputFormBundle,
    IdentityStagePlanParameters, IdentityStageUnconsumedInputs, PairedReaderEnvelopeSyncOutput,
    PairedReaderEnvelopeSyncOutputConstructorParams, PurgedRevokedDeviceOutput,
    PurgedRevokedDeviceOutputConstructorParams, RecoveredIdentityOutput,
    RegisteredEnvelopeKeysOutput, RevokedDeviceOutput, RotatedAuthorityOutput,
    RotatedAuthorityOutputConstructorParams, RotatedPqKeyCommitmentOutput, UpgradedCustodyOutput,
    UpgradedCustodyOutputConstructorParams,
};
use identity_stage_port::error::IdentityStageError;
use protocol_products::deployment_identity::SettlementTierIdentifier;
use protocol_products::envelope_and_pop_forms::EnvelopeAlgebraIdentifier;
use protocol_products::intent_and_voucher_forms::SignedIntentProduct;

use crate::error::{
    IdentityLifecycleError, IdentityLifecycleProjectionParams, LifecycleStageRefusal,
};

use super::fresh_dispatch::{
    dispatch_chain_forms_extract_intent, dispatch_envelope_verify_pop_if_configured,
    dispatch_identity_if_configured, dispatch_signature_verify_pq_rotation,
    dispatch_submission_if_configured, dispatch_wallet_if_configured,
};
use super::fresh_dispatch_custody::{
    dispatch_custody_probe_for_purge_or_recover, dispatch_custody_upgrade_and_verify,
    dispatch_recover_identity,
};
use super::fresh_dispatch_pairing::dispatch_q17g_pairing;
use super::interface::AccountLifecycleStage;
use super::store_helpers::{
    SettleStageOutputParams, StageLeaseAcquireResult, acquire_stage_lease, build_replayed_output,
    settle_stage_output,
};
use super::validation::validate_fresh_input_pre_custody;

struct FreshExecutionContext {
    execution_key: ExecutionStageIdempotencyKey,
    stage_key: StageIdempotencyKey,
    active_fencing_token: FencingToken,
    call_started_at_unix_millis: u64,
    input_fingerprint: InputFingerprint,
}

async fn dispatch_signed_intent_pipeline(
    stage: &AccountLifecycleStage,
    plan_params: &IdentityStagePlanParameters,
    ctx: &FreshExecutionContext,
    signed_intent: SignedIntentProduct,
) -> Result<(), IdentityStageError> {
    let op = plan_params.operation_kind();
    let intent =
        dispatch_chain_forms_extract_intent(stage, plan_params, ctx.stage_key, signed_intent)?;
    let intent = dispatch_wallet_if_configured(
        stage,
        plan_params,
        ctx.execution_key,
        ctx.input_fingerprint,
        intent,
    )
    .await?;
    dispatch_submission_if_configured(
        stage,
        op,
        ctx.execution_key,
        ctx.active_fencing_token,
        ctx.input_fingerprint,
        intent,
    )
    .await
}

async fn execute_validated_fresh_operation(
    stage: &AccountLifecycleStage,
    plan_params: &IdentityStagePlanParameters,
    ctx: FreshExecutionContext,
    output_form_bundle: IdentityStageOutputFormBundle,
    input: IdentityStageFreshInput,
) -> Result<IdentityStageOutput, IdentityStageError> {
    let op = plan_params.operation_kind();
    match input {
        IdentityStageFreshInput::BindIdentity(req) => {
            let intent = dispatch_chain_forms_extract_intent(
                stage,
                plan_params,
                ctx.stage_key,
                req.signed_intent,
            )?;
            let intent = dispatch_wallet_if_configured(
                stage,
                plan_params,
                ctx.execution_key,
                ctx.input_fingerprint,
                intent,
            )
            .await?;
            let intent = dispatch_identity_if_configured(
                stage,
                op,
                ctx.stage_key,
                req.principal.clone(),
                req.did_document_anchor.clone(),
                req.pq_key_commitment.clone(),
                intent,
            )
            .await?;
            dispatch_submission_if_configured(
                stage,
                op,
                ctx.execution_key,
                ctx.active_fencing_token,
                ctx.input_fingerprint,
                intent,
            )
            .await?;
            Ok(IdentityStageOutput::BoundIdentity(BoundIdentityOutput {
                principal: req.principal,
                handshake_key_commitment: req.handshake_key_commitment,
                pq_key_commitment: req.pq_key_commitment,
                did_document_anchor: req.did_document_anchor,
                output_form_bundle,
            }))
        }
        IdentityStageFreshInput::RegisterEnvelopeKeys(req) => {
            let intent = dispatch_envelope_verify_pop_if_configured(
                stage,
                op,
                ctx.stage_key,
                &req.principal,
                &req.envelope_public_key,
                &req.pop_statement,
                req.signed_intent,
            )
            .await?;
            dispatch_signed_intent_pipeline(stage, plan_params, &ctx, intent).await?;
            Ok(IdentityStageOutput::RegisteredEnvelopeKeys(
                RegisteredEnvelopeKeysOutput {
                    principal: req.principal,
                    envelope_public_key: req.envelope_public_key,
                    output_form_bundle,
                },
            ))
        }
        IdentityStageFreshInput::RotatePqKeyCommitment(req) => {
            let intent = dispatch_signature_verify_pq_rotation(
                stage,
                ctx.execution_key,
                &req.next_pq_key_commitment,
                req.signed_intent,
            )
            .await?;
            let intent =
                dispatch_chain_forms_extract_intent(stage, plan_params, ctx.stage_key, intent)?;
            dispatch_submission_if_configured(
                stage,
                op,
                ctx.execution_key,
                ctx.active_fencing_token,
                ctx.input_fingerprint,
                intent,
            )
            .await?;
            Ok(IdentityStageOutput::RotatedPqKeyCommitment(
                RotatedPqKeyCommitmentOutput {
                    principal: req.principal,
                    pq_key_commitment: req.next_pq_key_commitment,
                    output_form_bundle,
                },
            ))
        }
        IdentityStageFreshInput::CoordinateQ17gPairing(req) => {
            let pairwise_algebra = match plan_params.operation_params() {
                IdentityStageOperationPlanParams::CoordinateQ17gPairing(p) => p.pairwise_algebra,
                IdentityStageOperationPlanParams::BindIdentity(_)
                | IdentityStageOperationPlanParams::RegisterEnvelopeKeys(_)
                | IdentityStageOperationPlanParams::RotatePqKeyCommitment(_)
                | IdentityStageOperationPlanParams::AdmitDevice(_)
                | IdentityStageOperationPlanParams::RescopeDevice(_)
                | IdentityStageOperationPlanParams::RevokeDevice(_)
                | IdentityStageOperationPlanParams::PurgeRevokedDeviceLocalState(_)
                | IdentityStageOperationPlanParams::UpgradeCustodyInPlace(_)
                | IdentityStageOperationPlanParams::RecoverIdentity(_)
                | IdentityStageOperationPlanParams::RotateAuthority(_) => {
                    EnvelopeAlgebraIdentifier::MlKem1024Pairwise
                }
            };
            let (principal, pairwise_envelope) = dispatch_q17g_pairing(
                stage,
                plan_params,
                ctx.execution_key,
                ctx.stage_key,
                pairwise_algebra,
                req,
            )
            .await?;
            PairedReaderEnvelopeSyncOutput::try_new(
                PairedReaderEnvelopeSyncOutputConstructorParams {
                    principal,
                    pairwise_envelope,
                    output_form_bundle,
                },
            )
            .map(IdentityStageOutput::PairedReaderEnvelopeSync)
            .map_err(|err| {
                IdentityLifecycleError::StageDeclaration(err).into_identity_stage_error(
                    IdentityLifecycleProjectionParams {
                        operation: op,
                        unconsumed_inputs: IdentityStageUnconsumedInputs::None,
                    },
                )
            })
        }
        IdentityStageFreshInput::AdmitDevice(req) => {
            dispatch_signed_intent_pipeline(stage, plan_params, &ctx, req.signed_intent).await?;
            let (target_device_role, active_permissions) = match plan_params.operation_params() {
                IdentityStageOperationPlanParams::AdmitDevice(p) => {
                    (p.target_device_role, p.granted_permissions.clone())
                }
                IdentityStageOperationPlanParams::BindIdentity(_)
                | IdentityStageOperationPlanParams::RegisterEnvelopeKeys(_)
                | IdentityStageOperationPlanParams::RotatePqKeyCommitment(_)
                | IdentityStageOperationPlanParams::CoordinateQ17gPairing(_)
                | IdentityStageOperationPlanParams::RescopeDevice(_)
                | IdentityStageOperationPlanParams::RevokeDevice(_)
                | IdentityStageOperationPlanParams::PurgeRevokedDeviceLocalState(_)
                | IdentityStageOperationPlanParams::UpgradeCustodyInPlace(_)
                | IdentityStageOperationPlanParams::RecoverIdentity(_)
                | IdentityStageOperationPlanParams::RotateAuthority(_) => {
                    return Err(IdentityLifecycleError::LifecycleStage(
                        LifecycleStageRefusal::MissingInFlightCheckpoint,
                    )
                    .into_identity_stage_error(
                        IdentityLifecycleProjectionParams {
                            operation: op,
                            unconsumed_inputs: IdentityStageUnconsumedInputs::None,
                        },
                    ));
                }
            };
            Ok(IdentityStageOutput::AdmittedDevice(
                DeviceRegistryMutationOutput {
                    principal: req.principal,
                    device_key_commitment: req.device_key_commitment,
                    target_device_role,
                    active_permissions,
                    output_form_bundle,
                },
            ))
        }
        IdentityStageFreshInput::RescopeDevice(req) => {
            dispatch_signed_intent_pipeline(stage, plan_params, &ctx, req.signed_intent).await?;
            let (target_device_role, active_permissions) = match plan_params.operation_params() {
                IdentityStageOperationPlanParams::RescopeDevice(p) => {
                    (p.target_device_role, p.updated_permissions.clone())
                }
                IdentityStageOperationPlanParams::BindIdentity(_)
                | IdentityStageOperationPlanParams::RegisterEnvelopeKeys(_)
                | IdentityStageOperationPlanParams::RotatePqKeyCommitment(_)
                | IdentityStageOperationPlanParams::CoordinateQ17gPairing(_)
                | IdentityStageOperationPlanParams::AdmitDevice(_)
                | IdentityStageOperationPlanParams::RevokeDevice(_)
                | IdentityStageOperationPlanParams::PurgeRevokedDeviceLocalState(_)
                | IdentityStageOperationPlanParams::UpgradeCustodyInPlace(_)
                | IdentityStageOperationPlanParams::RecoverIdentity(_)
                | IdentityStageOperationPlanParams::RotateAuthority(_) => {
                    return Err(IdentityLifecycleError::LifecycleStage(
                        LifecycleStageRefusal::MissingInFlightCheckpoint,
                    )
                    .into_identity_stage_error(
                        IdentityLifecycleProjectionParams {
                            operation: op,
                            unconsumed_inputs: IdentityStageUnconsumedInputs::None,
                        },
                    ));
                }
            };
            Ok(IdentityStageOutput::RescopedDevice(
                DeviceRegistryMutationOutput {
                    principal: req.principal,
                    device_key_commitment: req.device_key_commitment,
                    target_device_role,
                    active_permissions,
                    output_form_bundle,
                },
            ))
        }
        IdentityStageFreshInput::RevokeDevice(req) => {
            dispatch_signed_intent_pipeline(stage, plan_params, &ctx, req.signed_intent).await?;
            Ok(IdentityStageOutput::RevokedDevice(RevokedDeviceOutput {
                principal: req.principal,
                device_key_commitment: req.device_key_commitment,
                revocation_tier: SettlementTierIdentifier::Hard,
                output_form_bundle,
            }))
        }
        IdentityStageFreshInput::PurgeRevokedDeviceLocalState(req) => {
            dispatch_custody_probe_for_purge_or_recover(
                stage,
                plan_params,
                ctx.stage_key,
                req.principal(),
            )
            .await?;
            PurgedRevokedDeviceOutput::try_new(PurgedRevokedDeviceOutputConstructorParams {
                principal: req.principal().clone(),
                device_key_commitment: req.device_key_commitment().clone(),
                purged_targets: BTreeSet::from([
                    IdentityLocalPurgeTarget::PersistedEnvelopes,
                    IdentityLocalPurgeTarget::RecipientEnvelopeSecrets,
                ]),
                output_form_bundle,
            })
            .map(IdentityStageOutput::PurgedRevokedDevice)
            .map_err(|err| {
                IdentityLifecycleError::StageDeclaration(err).into_identity_stage_error(
                    IdentityLifecycleProjectionParams {
                        operation: op,
                        unconsumed_inputs: IdentityStageUnconsumedInputs::None,
                    },
                )
            })
        }
        IdentityStageFreshInput::UpgradeCustodyInPlace(req) => {
            let target_version = match plan_params.operation_params() {
                IdentityStageOperationPlanParams::UpgradeCustodyInPlace(p) => {
                    p.target_adapter_version
                }
                IdentityStageOperationPlanParams::BindIdentity(_)
                | IdentityStageOperationPlanParams::RegisterEnvelopeKeys(_)
                | IdentityStageOperationPlanParams::RotatePqKeyCommitment(_)
                | IdentityStageOperationPlanParams::CoordinateQ17gPairing(_)
                | IdentityStageOperationPlanParams::AdmitDevice(_)
                | IdentityStageOperationPlanParams::RescopeDevice(_)
                | IdentityStageOperationPlanParams::RevokeDevice(_)
                | IdentityStageOperationPlanParams::PurgeRevokedDeviceLocalState(_)
                | IdentityStageOperationPlanParams::RecoverIdentity(_)
                | IdentityStageOperationPlanParams::RotateAuthority(_) => {
                    req.previous_adapter_version().saturating_add(1_u32)
                }
            };
            dispatch_custody_upgrade_and_verify(
                stage,
                plan_params,
                ctx.stage_key,
                ctx.call_started_at_unix_millis,
                target_version,
                &req,
            )
            .await?;
            UpgradedCustodyOutput::try_new(UpgradedCustodyOutputConstructorParams {
                principal: req.principal().clone(),
                retired_previous_adapter_version: req.previous_adapter_version(),
                active_adapter_version: target_version,
                output_form_bundle,
            })
            .map(IdentityStageOutput::UpgradedCustody)
            .map_err(|err| {
                IdentityLifecycleError::StageDeclaration(err).into_identity_stage_error(
                    IdentityLifecycleProjectionParams {
                        operation: op,
                        unconsumed_inputs: IdentityStageUnconsumedInputs::None,
                    },
                )
            })
        }
        IdentityStageFreshInput::RecoverIdentity(req) => {
            let recovery_mode = match plan_params.operation_params() {
                IdentityStageOperationPlanParams::RecoverIdentity(p) => p.recovery_mode,
                IdentityStageOperationPlanParams::BindIdentity(_)
                | IdentityStageOperationPlanParams::RegisterEnvelopeKeys(_)
                | IdentityStageOperationPlanParams::RotatePqKeyCommitment(_)
                | IdentityStageOperationPlanParams::CoordinateQ17gPairing(_)
                | IdentityStageOperationPlanParams::AdmitDevice(_)
                | IdentityStageOperationPlanParams::RescopeDevice(_)
                | IdentityStageOperationPlanParams::RevokeDevice(_)
                | IdentityStageOperationPlanParams::PurgeRevokedDeviceLocalState(_)
                | IdentityStageOperationPlanParams::UpgradeCustodyInPlace(_)
                | IdentityStageOperationPlanParams::RotateAuthority(_) => {
                    IdentityRecoveryMode::PreservePrincipalFromRootSeed
                }
            };
            dispatch_recover_identity(
                stage,
                plan_params,
                ctx.stage_key,
                ctx.call_started_at_unix_millis,
                &req.principal,
                recovery_mode,
            )
            .await?;
            Ok(IdentityStageOutput::RecoveredIdentity(
                RecoveredIdentityOutput {
                    principal: req.principal,
                    pq_key_commitment: req.pq_key_commitment,
                    envelope_public_key: req.recipient_envelope_public_key,
                    output_form_bundle,
                },
            ))
        }
        IdentityStageFreshInput::RotateAuthority(req) => {
            let previous_authority = req.current_authority().clone();
            let successor_authority = req.successor_authority().clone();
            let successor_pq_key_commitment = req.successor_pq_key_commitment().clone();
            let preserved_parameter_set = req.preserved_parameter_set().clone();
            let preserved_suite = req.preserved_suite().clone();
            let preserved_deployment = req.preserved_deployment().clone();
            let signed_intent = match IdentityStageFreshInput::RotateAuthority(req)
                .into_unconsumed_single_use_inputs()
            {
                IdentityStageUnconsumedInputs::SignedIntent(intent) => *intent,
                IdentityStageUnconsumedInputs::None
                | IdentityStageUnconsumedInputs::PairwisePairing { .. } => {
                    return Err(IdentityLifecycleError::LifecycleStage(
                        LifecycleStageRefusal::MissingInFlightCheckpoint,
                    )
                    .into_identity_stage_error(
                        IdentityLifecycleProjectionParams {
                            operation: op,
                            unconsumed_inputs: IdentityStageUnconsumedInputs::None,
                        },
                    ));
                }
            };
            let intent = dispatch_identity_if_configured(
                stage,
                op,
                ctx.stage_key,
                successor_authority.clone(),
                stage
                    .runtime_config
                    .resume_defaults
                    .did_document_anchor
                    .clone(),
                successor_pq_key_commitment.clone(),
                signed_intent,
            )
            .await?;
            dispatch_signed_intent_pipeline(stage, plan_params, &ctx, intent).await?;
            RotatedAuthorityOutput::try_new(RotatedAuthorityOutputConstructorParams {
                previous_authority,
                successor_authority,
                successor_pq_key_commitment,
                preserved_parameter_set,
                preserved_suite,
                preserved_deployment,
                output_form_bundle,
            })
            .map(IdentityStageOutput::RotatedAuthority)
            .map_err(|err| {
                IdentityLifecycleError::StageDeclaration(err).into_identity_stage_error(
                    IdentityLifecycleProjectionParams {
                        operation: op,
                        unconsumed_inputs: IdentityStageUnconsumedInputs::None,
                    },
                )
            })
        }
    }
}

pub(super) async fn execute_fresh_invocation(
    stage: &AccountLifecycleStage,
    plan_params: IdentityStagePlanParameters,
    idempotency_key: ExecutionStageIdempotencyKey,
    raw_input: IdentityStageFreshInput,
) -> Result<IdentityStageOutput, IdentityStageError> {
    let op: IdentityStageOperationKind = plan_params.operation_kind();
    let (validated_input, output_form_bundle) = validate_fresh_input_pre_custody(
        &stage.declaration,
        &stage.settings,
        &plan_params,
        raw_input,
    )?;

    let stage_key = idempotency_key.into_stage_idempotency_key();
    let mut input_slot = Some(validated_input);
    let acquire_res = acquire_stage_lease(stage, stage_key, op, || {
        input_slot
            .take()
            .map_or(IdentityStageUnconsumedInputs::None, |inp| {
                inp.into_unconsumed_single_use_inputs()
            })
    })
    .await?;

    let (active_fencing_token, call_started_at_unix_millis, input_fingerprint) = match acquire_res {
        StageLeaseAcquireResult::SettledOutputReplay => {
            drop(input_slot);
            return build_replayed_output(
                &stage.runtime_config.resume_defaults,
                &plan_params,
                output_form_bundle,
            )
            .map_err(|err| {
                err.into_identity_stage_error(IdentityLifecycleProjectionParams {
                    operation: op,
                    unconsumed_inputs: IdentityStageUnconsumedInputs::None,
                })
            });
        }
        StageLeaseAcquireResult::Granted {
            active_fencing_token,
            call_started_at_unix_millis,
            input_fingerprint,
        } => (
            active_fencing_token,
            call_started_at_unix_millis,
            input_fingerprint,
        ),
    };

    let input = match input_slot.take() {
        Some(inp) => inp,
        None => {
            return Err(IdentityLifecycleError::LifecycleStage(
                LifecycleStageRefusal::MissingInFlightCheckpoint,
            )
            .into_identity_stage_error(IdentityLifecycleProjectionParams {
                operation: op,
                unconsumed_inputs: IdentityStageUnconsumedInputs::None,
            }));
        }
    };

    let output = execute_validated_fresh_operation(
        stage,
        &plan_params,
        FreshExecutionContext {
            execution_key: idempotency_key,
            stage_key,
            active_fencing_token,
            call_started_at_unix_millis,
            input_fingerprint,
        },
        output_form_bundle,
        input,
    )
    .await?;

    settle_stage_output(
        stage,
        SettleStageOutputParams {
            stage_key,
            operation: op,
            active_fencing_token,
            input_fingerprint,
            fallback_timestamp_millis: call_started_at_unix_millis,
        },
    )
    .await?;

    Ok(output)
}
