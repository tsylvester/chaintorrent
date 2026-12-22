//! Synchronous mutex-guarded [`crate::port::ICustodyPort`] implementation with direct `tracing` instrumentation for [`super::CustodyPortSubstitute`].

use std::future::ready;
use std::sync::PoisonError;

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use tracing::{info, info_span, warn};

use crate::declaration::{
    CustodyOperationEffectProfile, CustodyOperationKind, CustodyStagePlanParams,
};
use crate::error::{
    CustodyFailedCapability, CustodyRecoveryAction, CustodyRefusalDetailKind,
    PreCustodyDisposition, PreCustodyRefusalDetail, ReplayOrClaimRefusalDetail,
};
use crate::port::{
    CustodyCallFuture, CustodyFamilyInput, CustodyInvocationEnvelope, CustodyPortParams,
    CustodyPortPayload, ICustodyPort,
};

use super::interface::{
    CustodyPortSubstitute, CustodySubstituteMemberError, CustodySubstituteState,
};
use super::interface_contract::InternalInvokeReturn;
use super::interface_substitute::{
    InFlightKeyEntry, SettledKeyEntry, SettledKeyOutcome, SubstituteStateInner,
};
use super::invoke_fingerprint::fingerprint_fresh_request;
use super::invoke_lifecycle::{prepare_finalize_upgrade, prepare_verify_upgrade};
use super::invoke_provision_and_store::{prepare_provision_device, prepare_provision_root};
use super::invoke_reads::execute_read_custodied_material;
use super::invoke_recovery_purge::{
    apply_prepared_mutation, prepare_purge_revoked, prepare_recover_root,
};
use super::invoke_resume::handle_resume_by_key;
use super::invoke_store::{prepare_persist_entitlement, prepare_store_issuance};
use super::invoke_validation::{
    ambiguous_member_error, empty_unconsumed, is_key_scope_valid, pre_custody_member_error,
    pre_custody_refusal, replay_refusal, validate_fresh_input,
};

fn emit_invoke_outcome_event(outcome: &InternalInvokeReturn, op: CustodyOperationKind) {
    match outcome {
        Ok(output) => {
            info!(
                operation = output.operation_kind().name(),
                outcome = "ok",
                "custody substitute invocation completed"
            );
        }
        Err(err) => {
            warn!(
                operation = op.name(),
                disposition = err.disposition().name(),
                refusal_detail_kind = err
                    .refusal_detail_kind()
                    .map_or("member_source", CustodyRefusalDetailKind::name),
                failed_capability = err.failed_capability().name(),
                recovery_action = err.recovery_action().name(),
                "custody substitute invocation refused or failed"
            );
        }
    }
}

fn handle_fresh_invocation(
    sub: &CustodyPortSubstitute,
    state: &mut SubstituteStateInner,
    plan_params: CustodyStagePlanParams,
    key: StageIdempotencyKey,
    input: Box<CustodyFamilyInput>,
) -> InternalInvokeReturn {
    let id = sub.declaration.identifier();
    let op = plan_params.operation_kind();
    let is_irreversible =
        op.effect_profile() != CustodyOperationEffectProfile::ReadOnlyNoIrreversibleEffect;

    if let Err(detail) = validate_fresh_input(&sub.declaration, plan_params, key, &input) {
        return Err(pre_custody_refusal(
            id,
            op,
            PreCustodyDisposition::ValueRefusal,
            *detail,
            input.into_unconsumed_inputs(),
        ));
    }

    if !is_irreversible {
        return match *input {
            CustodyFamilyInput::ReadCustodiedMaterial(req) => execute_read_custodied_material(
                &sub.wrapping_key,
                &sub.declaration,
                state,
                plan_params,
                *req,
            ),
            other @ CustodyFamilyInput::ProvisionRootAuthority(_)
            | other @ CustodyFamilyInput::ProvisionDeviceAndEnvelopeSecrets(_)
            | other @ CustodyFamilyInput::StoreErasedRzIssuanceSecret(_)
            | other @ CustodyFamilyInput::PersistEntitlementEnvelope(_)
            | other @ CustodyFamilyInput::VerifyAndStageInPlaceUpgrade(_)
            | other @ CustodyFamilyInput::FinalizeVerifiedUpgrade(_)
            | other @ CustodyFamilyInput::RecoverRootFromHolderSeed(_)
            | other @ CustodyFamilyInput::PurgeRevokedDeviceCustody(_) => Err(pre_custody_refusal(
                id,
                op,
                PreCustodyDisposition::ValueRefusal,
                PreCustodyRefusalDetail::ReceiptFormRefusal {
                    refused_slot: crate::error::CustodyRefusedSlot::Input(
                        crate::declaration::CustodyInputSlot::BlobHeader,
                    ),
                    operation_kind: op,
                },
                other.into_unconsumed_inputs(),
            )),
        };
    }

    let presented_fp = match fingerprint_fresh_request(&sub.wrapping_key, plan_params, &input) {
        Ok(fp) => fp,
        Err(err) => {
            return Err(pre_custody_member_error(
                id,
                op,
                PreCustodyDisposition::PreEffectFailure,
                CustodyFailedCapability::WrappingKeyAndUserPresence,
                CustodyRecoveryAction::UnlockKeystoreOrConfirmPresence,
                err,
                input.into_unconsumed_inputs(),
            ));
        }
    };

    if let Some(in_flight) = state.in_flight_keys.get(&key) {
        return Err(pre_custody_refusal(
            id,
            op,
            PreCustodyDisposition::PreEffectFailure,
            PreCustodyRefusalDetail::LiveLeaseConflict {
                key,
                active_fencing_token: in_flight.fencing_token,
            },
            input.into_unconsumed_inputs(),
        ));
    }

    if let Some(settled) = state.settled_keys.get(&key) {
        if settled.fingerprint != presented_fp {
            return Err(pre_custody_refusal(
                id,
                op,
                PreCustodyDisposition::ValueRefusal,
                PreCustodyRefusalDetail::KeyPayloadMismatch {
                    key: Box::new(key),
                    recorded_fingerprint: settled.fingerprint,
                    presented_fingerprint: presented_fp,
                },
                input.into_unconsumed_inputs(),
            ));
        }
        return match &settled.outcome {
            SettledKeyOutcome::Committed(output) => Ok(output.clone().into_family_output()),
            SettledKeyOutcome::ObservedFailure(outcome) => Err(replay_refusal(
                id,
                op,
                ReplayOrClaimRefusalDetail::ReplayedFailure {
                    key,
                    outcome: outcome.clone(),
                },
            )),
        };
    }

    let is_interrupted = state.active_state == CustodySubstituteState::InterruptedInFlight;
    let next_fencing = if is_interrupted {
        match state.last_fencing_token.advance() {
            Ok(token) => Some(token),
            Err(_) => {
                return Err(pre_custody_member_error(
                    id,
                    op,
                    PreCustodyDisposition::PreEffectFailure,
                    CustodyFailedCapability::IdempotencyLeaseAndOutcome,
                    CustodyRecoveryAction::AwaitActiveLeaseOrReconcileByKey,
                    CustodySubstituteMemberError::FencingSequenceExhausted {
                        last_token: state.last_fencing_token,
                    },
                    input.into_unconsumed_inputs(),
                ));
            }
        }
    } else {
        None
    };

    let prepared_mutation = match *input {
        CustodyFamilyInput::ProvisionRootAuthority(req) => prepare_provision_root(
            &sub.wrapping_key,
            &sub.declaration,
            state,
            plan_params,
            *req,
        ),
        CustodyFamilyInput::ProvisionDeviceAndEnvelopeSecrets(req) => prepare_provision_device(
            &sub.wrapping_key,
            &sub.declaration,
            state,
            plan_params,
            *req,
        ),
        CustodyFamilyInput::StoreErasedRzIssuanceSecret(req) => prepare_store_issuance(
            &sub.wrapping_key,
            &sub.declaration,
            state,
            plan_params,
            *req,
        ),
        CustodyFamilyInput::PersistEntitlementEnvelope(req) => prepare_persist_entitlement(
            &sub.wrapping_key,
            &sub.declaration,
            state,
            plan_params,
            *req,
        ),
        CustodyFamilyInput::VerifyAndStageInPlaceUpgrade(req) => {
            prepare_verify_upgrade(&sub.wrapping_key, &sub.declaration, state, plan_params, req)
        }
        CustodyFamilyInput::FinalizeVerifiedUpgrade(req) => {
            prepare_finalize_upgrade(&sub.declaration, state, plan_params, req)
        }
        CustodyFamilyInput::RecoverRootFromHolderSeed(req) => {
            prepare_recover_root(&sub.wrapping_key, &sub.declaration, state, plan_params, req)
        }
        CustodyFamilyInput::PurgeRevokedDeviceCustody(req) => {
            prepare_purge_revoked(&sub.declaration, state, plan_params, req)
        }
        CustodyFamilyInput::ReadCustodiedMaterial(_) => Err(pre_custody_refusal(
            id,
            op,
            PreCustodyDisposition::ValueRefusal,
            PreCustodyRefusalDetail::ReceiptFormRefusal {
                refused_slot: crate::error::CustodyRefusedSlot::Input(
                    crate::declaration::CustodyInputSlot::BlobHeader,
                ),
                operation_kind: op,
            },
            empty_unconsumed(),
        )),
    }?;

    if let Some(fencing_token) = next_fencing {
        state.last_fencing_token = fencing_token;
        state.in_flight_keys.insert(
            key,
            InFlightKeyEntry {
                fencing_token,
                fingerprint: presented_fp,
                operation_kind: op,
                plan_params,
                mutation: prepared_mutation,
            },
        );
        return Err(ambiguous_member_error(
            id,
            op,
            CustodySubstituteMemberError::InFlightMutationInterrupted { operation_kind: op },
        ));
    }

    let settled_output = apply_prepared_mutation(state, prepared_mutation);
    let family_output = settled_output.clone().into_family_output();
    state.settled_keys.insert(
        key,
        SettledKeyEntry {
            operation_kind: op,
            fingerprint: presented_fp,
            outcome: SettledKeyOutcome::Committed(settled_output),
        },
    );
    Ok(family_output)
}

fn invoke_sync(
    sub: &CustodyPortSubstitute,
    params: CustodyPortParams,
    payload: CustodyPortPayload,
) -> InternalInvokeReturn {
    let plan_params = params.plan_params;
    let id = sub.declaration.identifier();
    let op = plan_params.operation_kind();
    let is_resume_by_key = payload.envelope.is_resume_by_key();

    let mut guard = sub
        .shared_state
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    let active_state = guard.active_state;

    let span = info_span!(
        "custody_substitute_invoke",
        member = id.name(),
        operation = op.name(),
        device_role = plan_params.device_role().name(),
        is_resume_by_key,
        active_state = active_state.name(),
    );
    let _entered = span.enter();

    let outcome: InternalInvokeReturn = (|| {
        let key = payload.idempotency_key;
        if !is_key_scope_valid(plan_params, key.scope_kind()) {
            return Err(pre_custody_refusal(
                id,
                op,
                PreCustodyDisposition::ValueRefusal,
                PreCustodyRefusalDetail::InvalidExecutionIdempotencyKey { key },
                payload.into_unconsumed_inputs(),
            ));
        }

        let is_read_only =
            op.effect_profile() == CustodyOperationEffectProfile::ReadOnlyNoIrreversibleEffect;
        match active_state {
            CustodySubstituteState::LockedKeyring => {
                return Err(pre_custody_member_error(
                    id,
                    op,
                    PreCustodyDisposition::PreEffectFailure,
                    CustodyFailedCapability::WrappingKeyAndUserPresence,
                    CustodyRecoveryAction::UnlockKeystoreOrConfirmPresence,
                    CustodySubstituteMemberError::KeyringLocked {
                        operation_kind: op,
                        user_presence_mode: plan_params.user_presence_mode(),
                    },
                    payload.into_unconsumed_inputs(),
                ));
            }
            CustodySubstituteState::BackingStoreOffline => {
                return Err(pre_custody_member_error(
                    id,
                    op,
                    PreCustodyDisposition::PreEffectFailure,
                    CustodyFailedCapability::WrappingKeyAndUserPresence,
                    CustodyRecoveryAction::UnlockKeystoreOrConfirmPresence,
                    CustodySubstituteMemberError::BackingStoreUnavailable { operation_kind: op },
                    payload.into_unconsumed_inputs(),
                ));
            }
            CustodySubstituteState::InterruptedInFlight if is_read_only => {
                return Err(pre_custody_member_error(
                    id,
                    op,
                    PreCustodyDisposition::PreEffectFailure,
                    CustodyFailedCapability::WrappingKeyAndUserPresence,
                    CustodyRecoveryAction::UnlockKeystoreOrConfirmPresence,
                    CustodySubstituteMemberError::BackingStoreUnavailable { operation_kind: op },
                    payload.into_unconsumed_inputs(),
                ));
            }
            CustodySubstituteState::ContendedLease if !is_read_only => {
                let active_fencing_token = guard
                    .in_flight_keys
                    .get(&key)
                    .map_or(guard.last_fencing_token, |e| e.fencing_token);
                return Err(pre_custody_refusal(
                    id,
                    op,
                    PreCustodyDisposition::PreEffectFailure,
                    PreCustodyRefusalDetail::LiveLeaseConflict {
                        key,
                        active_fencing_token,
                    },
                    payload.into_unconsumed_inputs(),
                ));
            }
            CustodySubstituteState::Healthy
            | CustodySubstituteState::UpgradeIdentityMismatch
            | CustodySubstituteState::HeldEnvelopeDecryptionFailed
            | CustodySubstituteState::RecoveryPrincipalConflict
            | CustodySubstituteState::InterruptedInFlight
            | CustodySubstituteState::ContendedLease => {}
        }

        match payload.envelope {
            CustodyInvocationEnvelope::ResumeByKey => {
                handle_resume_by_key(sub, &mut guard, plan_params, key)
            }
            CustodyInvocationEnvelope::Fresh(input) => {
                handle_fresh_invocation(sub, &mut guard, plan_params, key, input)
            }
        }
    })();

    emit_invoke_outcome_event(&outcome, op);
    drop(guard);
    outcome
}

impl ICustodyPort for CustodyPortSubstitute {
    fn invoke<'a>(
        &'a self,
        params: CustodyPortParams,
        payload: CustodyPortPayload,
    ) -> CustodyCallFuture<'a> {
        let outcome = invoke_sync(self, params, payload);
        Box::pin(ready(outcome))
    }
}
