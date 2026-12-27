//! Durable lease acquisition and key-resumption intake helpers for [`super::invoke`].

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, FencingToken, InputFingerprint,
};
use idempotency_store_port::declaration::{IdempotencyNamespace, ServiceDeduplicationIdentity};
use idempotency_store_port::port::{StageLeaseAcquisitionDecision, StageResumeDecision};
use lifecycle_port::acceptance::LifecycleAcceptedForms;
use lifecycle_port::declaration::{
    LifecycleAuthorizationReceiptParams, LifecycleCommandProductReceiptParams,
    LifecycleCommandView, LifecycleExpectedCommandRelation, LifecycleFamilyOutput,
    LifecycleInvocationEnvelope, LifecycleOperationKind, SingleUseLifecycleAuthorizationProduct,
};
use lifecycle_port::error::{
    LifecycleError, LifecyclePostCustodyDisposition, LifecyclePreCustodyDisposition,
};

use crate::error::{
    LaunchdErrorContext, LaunchdLocalFailureDetail, LaunchdLocalFailureKind,
    LaunchdLocalFailureNewParams, LaunchdSupervisorPhase,
};

use super::interface::LaunchdLifecycleAdapter;
use super::invoke_ops::{local_post_custody_error, local_pre_custody_error};
use super::store_dispatch::{
    AcquireStoreInputs, call_store_acquire_lease, call_store_resume_by_key,
};
use super::store_ops::{
    build_custody_slots_for_acquire, build_dedup_identity, build_input_fingerprint_record,
    decode_settled_replay, map_store_error_to_lifecycle_error,
};

pub(super) struct GrantedLeaseContext {
    pub(super) cmd_view: LifecycleCommandView,
    pub(super) active_fencing_token: FencingToken,
    pub(super) input_fingerprint: InputFingerprint,
    pub(super) deduplication_identity: Option<ServiceDeduplicationIdentity>,
    pub(super) fresh_authorization: Option<SingleUseLifecycleAuthorizationProduct>,
    pub(super) is_fresh: bool,
}

pub(super) enum LeasePhaseResult {
    Replayed(LifecycleFamilyOutput),
    Granted(Box<GrantedLeaseContext>),
}

pub(super) async fn acquire_or_resume_lease(
    adapter: &LaunchdLifecycleAdapter,
    operation: LifecycleOperationKind,
    stage_key: ExecutionStageIdempotencyKey,
    accepted_forms: &LifecycleAcceptedForms,
    pre_context: &LaunchdErrorContext,
    staged_key: &(IdempotencyNamespace, ExecutionStageIdempotencyKey),
    envelope: LifecycleInvocationEnvelope,
) -> Result<LeasePhaseResult, Box<LifecycleError>> {
    let stage_key_wide = stage_key.into_stage_idempotency_key();
    let now = adapter.clock.now_unix_millis();

    match envelope {
        LifecycleInvocationEnvelope::Fresh(input) => {
            let command = input.command;
            let authorization = input.authorization;
            let cmd_view = match command.decode_receipt(LifecycleCommandProductReceiptParams {
                accepted_form: accepted_forms.accepted_command_form,
            }) {
                Ok(view) => view,
                Err(_) => {
                    return Err(local_pre_custody_error(
                        LifecyclePreCustodyDisposition::ValueRefusal,
                        pre_context.clone(),
                        LaunchdLocalFailureDetail::new(LaunchdLocalFailureNewParams {
                            kind: LaunchdLocalFailureKind::PlistSerialization,
                            phase: LaunchdSupervisorPhase::PreFlight,
                            exit_code: None,
                        }),
                        authorization,
                    ));
                }
            };
            if let Some(auth) = authorization.as_ref()
                && auth
                    .decode_receipt(LifecycleAuthorizationReceiptParams {
                        accepted_form: auth.form_descriptor(),
                        expected_command: Some(LifecycleExpectedCommandRelation {
                            command: &command,
                            accepted_command_form: accepted_forms.accepted_command_form,
                        }),
                    })
                    .is_err()
            {
                return Err(local_pre_custody_error(
                    LifecyclePreCustodyDisposition::ValueRefusal,
                    pre_context.clone(),
                    LaunchdLocalFailureDetail::new(LaunchdLocalFailureNewParams {
                        kind: LaunchdLocalFailureKind::PermissionDenied,
                        phase: LaunchdSupervisorPhase::PreFlight,
                        exit_code: None,
                    }),
                    authorization,
                ));
            }

            let dedup = match build_dedup_identity(&adapter.settings, &cmd_view) {
                Ok(id) => id,
                Err(detail) => {
                    return Err(local_pre_custody_error(
                        LifecyclePreCustodyDisposition::ValueRefusal,
                        pre_context.clone(),
                        detail,
                        authorization,
                    ));
                }
            };
            let (fp_record, fp_slots) = match build_input_fingerprint_record(
                &adapter.fingerprint_config,
                &command,
                authorization.as_ref(),
            ) {
                Ok(pair) => pair,
                Err(_) => {
                    return Err(local_pre_custody_error(
                        LifecyclePreCustodyDisposition::PreEffectFailure,
                        pre_context.clone(),
                        LaunchdLocalFailureDetail::new(LaunchdLocalFailureNewParams {
                            kind: LaunchdLocalFailureKind::PlistSerialization,
                            phase: LaunchdSupervisorPhase::CustodyLease,
                            exit_code: None,
                        }),
                        authorization,
                    ));
                }
            };
            let composite_fp = fp_record.composite_fingerprint();
            let (custody_slots, custody_slot_forms) =
                match build_custody_slots_for_acquire(authorization.as_ref()) {
                    Ok(pair) => pair,
                    Err(_) => {
                        return Err(local_pre_custody_error(
                            LifecyclePreCustodyDisposition::PreEffectFailure,
                            pre_context.clone(),
                            LaunchdLocalFailureDetail::new(LaunchdLocalFailureNewParams {
                                kind: LaunchdLocalFailureKind::PlistSerialization,
                                phase: LaunchdSupervisorPhase::CustodyLease,
                                exit_code: None,
                            }),
                            authorization,
                        ));
                    }
                };

            let decision = match call_store_acquire_lease(
                adapter,
                AcquireStoreInputs {
                    lifecycle_op: operation,
                    stage_key: stage_key_wide,
                    call_started_at_unix_millis: now,
                    input_fingerprint: fp_record,
                    fingerprint_slots: fp_slots,
                    custody_slots,
                    custody_slot_forms,
                    deduplication_identity: dedup.clone(),
                },
            )
            .await
            {
                Ok(decision) => decision,
                Err(store_err) => {
                    return Err(map_store_error_to_lifecycle_error(
                        store_err,
                        pre_context.clone(),
                        authorization,
                    ));
                }
            };

            match decision {
                StageLeaseAcquisitionDecision::SettledReplay(replay) => {
                    let outcome =
                        decode_settled_replay(&replay, accepted_forms.computed_outcome_form)?;
                    Ok(LeasePhaseResult::Replayed(LifecycleFamilyOutput {
                        outcome,
                    }))
                }
                StageLeaseAcquisitionDecision::LeaseGranted(grant) => {
                    adapter.stage_command(staged_key.clone(), command);
                    Ok(LeasePhaseResult::Granted(Box::new(GrantedLeaseContext {
                        cmd_view,
                        active_fencing_token: grant.active_fencing_token,
                        input_fingerprint: composite_fp,
                        deduplication_identity: Some(dedup),
                        fresh_authorization: authorization,
                        is_fresh: true,
                    })))
                }
            }
        }
        LifecycleInvocationEnvelope::ResumeByKey => {
            let decision =
                call_store_resume_by_key(adapter, operation, stage_key, now, accepted_forms)
                    .await
                    .map_err(|store_err| {
                        map_store_error_to_lifecycle_error(store_err, pre_context.clone(), None)
                    })?;
            match decision {
                StageResumeDecision::SettledReplay(replay) => {
                    let outcome =
                        decode_settled_replay(&replay, accepted_forms.computed_outcome_form)?;
                    Ok(LeasePhaseResult::Replayed(LifecycleFamilyOutput {
                        outcome,
                    }))
                }
                StageResumeDecision::ReclaimedInFlight(resumed) => {
                    let Some(command) = adapter.get_staged_command(staged_key) else {
                        return Err(local_post_custody_error(
                            LifecyclePostCustodyDisposition::AmbiguousInFlight,
                            pre_context.clone(),
                            LaunchdLocalFailureDetail::new(LaunchdLocalFailureNewParams {
                                kind: LaunchdLocalFailureKind::UnitNotFound,
                                phase: LaunchdSupervisorPhase::CustodyLease,
                                exit_code: None,
                            }),
                        ));
                    };
                    let cmd_view = command
                        .decode_receipt(LifecycleCommandProductReceiptParams {
                            accepted_form: accepted_forms.accepted_command_form,
                        })
                        .map_err(|_| {
                            local_post_custody_error(
                                LifecyclePostCustodyDisposition::AmbiguousInFlight,
                                pre_context.clone(),
                                LaunchdLocalFailureDetail::new(LaunchdLocalFailureNewParams {
                                    kind: LaunchdLocalFailureKind::PlistSerialization,
                                    phase: LaunchdSupervisorPhase::CustodyLease,
                                    exit_code: None,
                                }),
                            )
                        })?;
                    Ok(LeasePhaseResult::Granted(Box::new(GrantedLeaseContext {
                        cmd_view,
                        active_fencing_token: resumed.active_fencing_token,
                        input_fingerprint: resumed.recorded_fingerprint.composite_fingerprint(),
                        deduplication_identity: resumed.recorded_deduplication,
                        fresh_authorization: None,
                        is_fresh: false,
                    })))
                }
            }
        }
    }
}
