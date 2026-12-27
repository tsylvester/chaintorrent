//! Lease acquisition, key-resume, pre-mutation host conflict inspection, and irreversible lock/service mutation helpers for [`super::invoke`].

use std::time::Duration;

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, FencingToken, InputFingerprint, ObservedSettlementFactKind,
    StageIdempotencyKey,
};
use idempotency_store_port::declaration::{ServiceDeduplicationIdentity, SingleUseCustodyValue};
use idempotency_store_port::port::{StageLeaseAcquisitionDecision, StageResumeDecision};
use lifecycle_port::acceptance::LifecycleAcceptedForms;
use lifecycle_port::declaration::{
    LifecycleAuthorizationReceiptParams, LifecycleAuthorizationSlotForm,
    LifecycleCommandProductReceiptParams, LifecycleCommandView, LifecycleExpectedCommandRelation,
    LifecycleFamilyInput, LifecycleFamilyOutput, LifecycleFinalityMode,
    LifecycleInvocationEnvelope, LifecycleLockOutcomeView, LifecycleLockStatus,
    LifecycleOperationKind, LifecycleOutcomeProduct, LifecycleOutcomeProductConstructorParams,
    LifecycleOutcomeView, LifecycleTargetKind, SingleUseLifecycleAuthorizationProduct,
};
use lifecycle_port::error::{
    LifecycleError, LifecyclePostCustodyDisposition, LifecyclePreCustodyDisposition,
};

use crate::error::ScheduledTaskSupervisorFailureKind;

use super::interface::ScheduledTaskLifecycleAdapter;
use super::invoke::{
    StagedCommandKey, commit_fresh_authorization, map_fs_post_err, supervisor_post_err,
    supervisor_pre_err,
};
use super::lock_file::{PersistedLockRecord, read_lock_file, remove_lock_file, write_lock_file};
use super::store::{
    AcquireStoreInputs, call_store_acquire_lease, call_store_resume_by_key,
    decode_replayed_outcome, map_store_error,
};
use super::store_codec::{
    build_custody_slots_for_acquire, build_dedup_identity, build_input_fingerprint_record,
    reconstruct_authorization_from_wrapper,
};
use super::supervisor::{ObservedHostConflict, encode_observed_lifecycle_fact_bytes};
use super::telemetry::emit_deadline_elapsed;

pub(super) struct ActiveLeaseContext {
    pub(super) active_fencing_token: FencingToken,
    pub(super) input_fingerprint: InputFingerprint,
    pub(super) deduplication_identity: Option<ServiceDeduplicationIdentity>,
    pub(super) cmd_view: LifecycleCommandView,
    pub(super) fresh_authorization: Option<SingleUseLifecycleAuthorizationProduct>,
    pub(super) is_fresh: bool,
}

pub(super) enum LeaseAcquisitionOutcome {
    Replayed(LifecycleFamilyOutput),
    Granted(Box<ActiveLeaseContext>),
}

pub(super) async fn acquire_or_resume_lease(
    adapter: &ScheduledTaskLifecycleAdapter,
    operation: LifecycleOperationKind,
    idempotency_key: ExecutionStageIdempotencyKey,
    initial_now: u64,
    accepted_forms: &LifecycleAcceptedForms,
    staged_key: &StagedCommandKey,
    envelope: LifecycleInvocationEnvelope,
) -> Result<LeaseAcquisitionOutcome, Box<LifecycleError>> {
    match envelope {
        LifecycleInvocationEnvelope::Fresh(input) => {
            acquire_fresh_lease(
                adapter,
                operation,
                idempotency_key,
                initial_now,
                accepted_forms,
                staged_key,
                input,
            )
            .await
        }
        LifecycleInvocationEnvelope::ResumeByKey => {
            resume_lease_by_key(
                adapter,
                operation,
                idempotency_key,
                initial_now,
                accepted_forms,
                staged_key,
            )
            .await
        }
    }
}

async fn acquire_fresh_lease(
    adapter: &ScheduledTaskLifecycleAdapter,
    operation: LifecycleOperationKind,
    idempotency_key: ExecutionStageIdempotencyKey,
    initial_now: u64,
    accepted_forms: &LifecycleAcceptedForms,
    staged_key: &StagedCommandKey,
    input: LifecycleFamilyInput,
) -> Result<LeaseAcquisitionOutcome, Box<LifecycleError>> {
    let cmd_view = match input
        .command
        .decode_receipt(LifecycleCommandProductReceiptParams {
            accepted_form: accepted_forms.accepted_command_form,
        }) {
        Ok(view) => view,
        Err(_) => {
            return Err(supervisor_pre_err(
                operation,
                LifecyclePreCustodyDisposition::ValueRefusal,
                ScheduledTaskSupervisorFailureKind::TaskDefinitionRejected,
                input.authorization,
            ));
        }
    };
    if let (LifecycleAuthorizationSlotForm::Required(auth_form), Some(auth)) = (
        accepted_forms.accepted_authorization_slot,
        input.authorization.as_ref(),
    ) && auth
        .decode_receipt(LifecycleAuthorizationReceiptParams {
            accepted_form: auth_form,
            expected_command: Some(LifecycleExpectedCommandRelation {
                command: &input.command,
                accepted_command_form: accepted_forms.accepted_command_form,
            }),
        })
        .is_err()
    {
        return Err(supervisor_pre_err(
            operation,
            LifecyclePreCustodyDisposition::ValueRefusal,
            ScheduledTaskSupervisorFailureKind::TaskDefinitionRejected,
            input.authorization,
        ));
    }

    let LifecycleFamilyInput {
        command,
        authorization,
    } = input;
    let (input_fingerprint_record, fingerprint_slots) =
        match build_input_fingerprint_record(adapter, &command, authorization.as_ref()) {
            Ok(pair) => pair,
            Err(_) => {
                return Err(supervisor_pre_err(
                    operation,
                    LifecyclePreCustodyDisposition::ValueRefusal,
                    ScheduledTaskSupervisorFailureKind::TaskDefinitionRejected,
                    authorization,
                ));
            }
        };
    let deduplication_identity = match build_dedup_identity(&cmd_view) {
        Ok(dedup) => dedup,
        Err(_) => {
            return Err(supervisor_pre_err(
                operation,
                LifecyclePreCustodyDisposition::ValueRefusal,
                ScheduledTaskSupervisorFailureKind::TaskDefinitionRejected,
                authorization,
            ));
        }
    };
    let (custody_slots, custody_slot_forms) =
        match build_custody_slots_for_acquire(authorization.as_ref()) {
            Ok(pair) => pair,
            Err(_) => {
                return Err(supervisor_pre_err(
                    operation,
                    LifecyclePreCustodyDisposition::ValueRefusal,
                    ScheduledTaskSupervisorFailureKind::TaskDefinitionRejected,
                    authorization,
                ));
            }
        };
    let composite_fingerprint = input_fingerprint_record.composite_fingerprint();
    let decision = match call_store_acquire_lease(
        adapter,
        AcquireStoreInputs {
            stage_key: idempotency_key.into_stage_idempotency_key(),
            call_started_at_unix_millis: initial_now,
            input_fingerprint: input_fingerprint_record,
            fingerprint_slots,
            custody_slots,
            custody_slot_forms,
            deduplication_identity: deduplication_identity.clone(),
        },
    )
    .await
    {
        Ok(decision) => decision,
        Err(store_err) => {
            return Err(Box::new(map_store_error(
                operation,
                store_err,
                authorization,
                accepted_forms.accepted_authorization_slot,
            )));
        }
    };
    match decision {
        StageLeaseAcquisitionDecision::SettledReplay(settled_replay) => {
            let outcome = decode_replayed_outcome(
                operation,
                &settled_replay,
                accepted_forms.computed_outcome_form,
            )?;
            commit_fresh_authorization(operation, authorization)?;
            Ok(LeaseAcquisitionOutcome::Replayed(LifecycleFamilyOutput {
                outcome,
            }))
        }
        StageLeaseAcquisitionDecision::LeaseGranted(grant) => {
            adapter
                .supervisor
                .stage_command(staged_key.clone(), command);
            Ok(LeaseAcquisitionOutcome::Granted(Box::new(
                ActiveLeaseContext {
                    active_fencing_token: grant.active_fencing_token,
                    input_fingerprint: composite_fingerprint,
                    deduplication_identity: Some(deduplication_identity),
                    cmd_view,
                    fresh_authorization: authorization,
                    is_fresh: true,
                },
            )))
        }
    }
}

async fn resume_lease_by_key(
    adapter: &ScheduledTaskLifecycleAdapter,
    operation: LifecycleOperationKind,
    idempotency_key: ExecutionStageIdempotencyKey,
    initial_now: u64,
    accepted_forms: &LifecycleAcceptedForms,
    staged_key: &StagedCommandKey,
) -> Result<LeaseAcquisitionOutcome, Box<LifecycleError>> {
    let decision =
        match call_store_resume_by_key(adapter, idempotency_key, initial_now, accepted_forms).await
        {
            Ok(decision) => decision,
            Err(store_err) => {
                return Err(Box::new(map_store_error(
                    operation,
                    store_err,
                    None,
                    accepted_forms.accepted_authorization_slot,
                )));
            }
        };
    match decision {
        StageResumeDecision::SettledReplay(settled_replay) => {
            let outcome = decode_replayed_outcome(
                operation,
                &settled_replay,
                accepted_forms.computed_outcome_form,
            )?;
            Ok(LeaseAcquisitionOutcome::Replayed(LifecycleFamilyOutput {
                outcome,
            }))
        }
        StageResumeDecision::ReclaimedInFlight(resumed) => {
            let Some(command) = adapter.supervisor.get_staged_command(staged_key) else {
                return Err(supervisor_pre_err(
                    operation,
                    LifecyclePreCustodyDisposition::ValueRefusal,
                    ScheduledTaskSupervisorFailureKind::TaskNotRegistered,
                    None,
                ));
            };
            let cmd_view = command
                .decode_receipt(LifecycleCommandProductReceiptParams {
                    accepted_form: accepted_forms.accepted_command_form,
                })
                .map_err(|_| {
                    supervisor_pre_err(
                        operation,
                        LifecyclePreCustodyDisposition::ValueRefusal,
                        ScheduledTaskSupervisorFailureKind::TaskDefinitionRejected,
                        None,
                    )
                })?;
            if let LifecycleAuthorizationSlotForm::Required(auth_form) =
                accepted_forms.accepted_authorization_slot
            {
                let Some(slot) = resumed.in_flight_custody_slots.first() else {
                    return Err(supervisor_pre_err(
                        operation,
                        LifecyclePreCustodyDisposition::ValueRefusal,
                        ScheduledTaskSupervisorFailureKind::TaskDefinitionRejected,
                        None,
                    ));
                };
                let SingleUseCustodyValue::RawWrapper(wrapper) = slot.borrow_value() else {
                    return Err(supervisor_pre_err(
                        operation,
                        LifecyclePreCustodyDisposition::ValueRefusal,
                        ScheduledTaskSupervisorFailureKind::TaskDefinitionRejected,
                        None,
                    ));
                };
                let reconstructed = reconstruct_authorization_from_wrapper(auth_form, wrapper)
                    .map_err(|_| {
                        supervisor_pre_err(
                            operation,
                            LifecyclePreCustodyDisposition::ValueRefusal,
                            ScheduledTaskSupervisorFailureKind::TaskDefinitionRejected,
                            None,
                        )
                    })?;
                if reconstructed
                    .decode_receipt(LifecycleAuthorizationReceiptParams {
                        accepted_form: auth_form,
                        expected_command: Some(LifecycleExpectedCommandRelation {
                            command: &command,
                            accepted_command_form: accepted_forms.accepted_command_form,
                        }),
                    })
                    .is_err()
                {
                    return Err(supervisor_pre_err(
                        operation,
                        LifecyclePreCustodyDisposition::ValueRefusal,
                        ScheduledTaskSupervisorFailureKind::TaskDefinitionRejected,
                        None,
                    ));
                }
            }
            Ok(LeaseAcquisitionOutcome::Granted(Box::new(
                ActiveLeaseContext {
                    active_fencing_token: resumed.active_fencing_token,
                    input_fingerprint: resumed.recorded_fingerprint.composite_fingerprint(),
                    deduplication_identity: resumed.recorded_deduplication,
                    cmd_view,
                    fresh_authorization: None,
                    is_fresh: false,
                },
            )))
        }
    }
}

pub(super) async fn check_host_conflict(
    adapter: &ScheduledTaskLifecycleAdapter,
    operation: LifecycleOperationKind,
    finality_mode: Option<LifecycleFinalityMode>,
    stage_key: StageIdempotencyKey,
    cmd_view: &LifecycleCommandView,
) -> Result<Option<ObservedHostConflict>, Box<LifecycleError>> {
    match cmd_view {
        LifecycleCommandView::SingleInstanceLock(lock_cmd) => {
            if !matches!(
                operation,
                LifecycleOperationKind::AcquireLock | LifecycleOperationKind::ReleaseLock
            ) {
                return Ok(None);
            }
            let effective_deadline = adapter.settings.supervisor_deadline_millis();
            let record = read_lock_file(
                adapter,
                &lock_cmd.service_unit_id,
                stage_key,
                effective_deadline,
            )
            .await
            .map_err(|err| map_fs_post_err(operation, err))?;
            let Some(entry) = record else {
                return Ok(None);
            };
            let now = adapter.supervisor.current_unix_millis();
            if entry.lease_expires_at_unix_millis <= now
                || entry.holder_instance_id == adapter.supervisor.instance_id()
                || !entry.owner_matches(&lock_cmd.owner_principal)
            {
                return Ok(None);
            }
            Ok(Some(ObservedHostConflict {
                fact_kind: ObservedSettlementFactKind::CounterpartyStateOccupied,
                observed_at_unix_millis: now.max(entry.acquired_at_unix_millis),
                observed_fact_bytes: encode_observed_lifecycle_fact_bytes(
                    operation,
                    LifecycleTargetKind::SingleInstanceLock,
                    LifecycleLockStatus::HeldByOtherInstance.wire_code(),
                    0_u8,
                    entry.fencing_token,
                ),
                failure_kind: ScheduledTaskSupervisorFailureKind::LockContention,
            }))
        }
        LifecycleCommandView::DaemonService(svc_cmd) => Ok(adapter
            .supervisor
            .check_service_conflict(operation, finality_mode, svc_cmd)),
    }
}

pub(super) async fn execute_host_mutation(
    adapter: &ScheduledTaskLifecycleAdapter,
    operation: LifecycleOperationKind,
    finality_mode: Option<LifecycleFinalityMode>,
    stage_key: StageIdempotencyKey,
    active_fencing_token: FencingToken,
    accepted_forms: &LifecycleAcceptedForms,
    cmd_view: &LifecycleCommandView,
) -> Result<LifecycleOutcomeProduct, Box<LifecycleError>> {
    let now = adapter.supervisor.current_unix_millis();
    let provisional = accepted_forms.computed_outcome_form.is_provisional();
    let outcome_view = match cmd_view {
        LifecycleCommandView::SingleInstanceLock(lock_cmd) => {
            let effective_deadline = adapter.settings.supervisor_deadline_millis();
            let lock_status = match operation {
                LifecycleOperationKind::AcquireLock => {
                    let Some(lease_expires_at_unix_millis) =
                        now.checked_add(lock_cmd.lease_ttl_millis)
                    else {
                        return Err(supervisor_post_err(
                            operation,
                            LifecyclePostCustodyDisposition::AmbiguousInFlight,
                            ScheduledTaskSupervisorFailureKind::SupervisorProtocolFault,
                        ));
                    };
                    let record = PersistedLockRecord {
                        holder_instance_id: adapter.supervisor.instance_id(),
                        fencing_token: active_fencing_token,
                        acquired_at_unix_millis: now,
                        lease_expires_at_unix_millis,
                        provisional,
                        owner_principal: lock_cmd.owner_principal.clone(),
                    };
                    write_lock_file(
                        adapter,
                        &lock_cmd.service_unit_id,
                        stage_key,
                        active_fencing_token,
                        effective_deadline,
                        &record,
                    )
                    .await
                    .map_err(|err| map_fs_post_err(operation, err))?;
                    LifecycleLockStatus::HeldByCaller
                }
                LifecycleOperationKind::ReleaseLock => {
                    remove_lock_file(
                        adapter,
                        &lock_cmd.service_unit_id,
                        stage_key,
                        active_fencing_token,
                        effective_deadline,
                    )
                    .await
                    .map_err(|err| map_fs_post_err(operation, err))?;
                    LifecycleLockStatus::Unlocked
                }
                LifecycleOperationKind::InspectLock
                | LifecycleOperationKind::InstallService
                | LifecycleOperationKind::StartService
                | LifecycleOperationKind::StopService
                | LifecycleOperationKind::RestartService
                | LifecycleOperationKind::EnableService
                | LifecycleOperationKind::InspectService
                | LifecycleOperationKind::RemoveService
                | LifecycleOperationKind::FinalizeService
                | LifecycleOperationKind::CompensateService => LifecycleLockStatus::Unlocked,
            };
            LifecycleOutcomeView::LockOutcome(LifecycleLockOutcomeView {
                host_platform: lock_cmd.host_platform,
                privilege_scope: lock_cmd.privilege_scope,
                lock_scope: lock_cmd.lock_scope,
                provisional,
                owner_principal: lock_cmd.owner_principal.clone(),
                service_unit_id: lock_cmd.service_unit_id.clone(),
                lock_status,
                fencing_token: active_fencing_token,
                observed_at_unix_millis: now,
            })
        }
        LifecycleCommandView::DaemonService(svc_cmd) => {
            let effective_deadline = adapter
                .settings
                .supervisor_deadline_millis()
                .min(svc_cmd.operation_deadline_millis);
            let codec = accepted_forms
                .binary_root_codec
                .unwrap_or(svc_cmd.binary_commitment.form().codec_kind());
            let folder_prefix = adapter.settings.task_folder_prefix().as_str();
            let mut_res = tokio::time::timeout(Duration::from_millis(effective_deadline), async {
                adapter.supervisor.apply_service_mutation(
                    super::supervisor_mutate::ServiceMutationRequest {
                        folder_prefix,
                        operation,
                        finality_mode,
                        active_fencing_token,
                        provisional,
                        binary_root_codec: codec,
                        cmd: svc_cmd,
                    },
                )
            })
            .await;
            let svc_view = match mut_res {
                Ok(Ok(view)) => view,
                Ok(Err(_)) => {
                    return Err(supervisor_post_err(
                        operation,
                        LifecyclePostCustodyDisposition::AmbiguousInFlight,
                        ScheduledTaskSupervisorFailureKind::TaskDefinitionRejected,
                    ));
                }
                Err(_) => {
                    emit_deadline_elapsed(operation, effective_deadline);
                    return Err(supervisor_post_err(
                        operation,
                        LifecyclePostCustodyDisposition::AmbiguousInFlight,
                        ScheduledTaskSupervisorFailureKind::SupervisorDeadlineElapsed,
                    ));
                }
            };
            LifecycleOutcomeView::ServiceOutcome(svc_view)
        }
    };
    LifecycleOutcomeProduct::try_new(LifecycleOutcomeProductConstructorParams {
        form_descriptor: accepted_forms.computed_outcome_form,
        view: outcome_view,
    })
    .map_err(|_| {
        supervisor_post_err(
            operation,
            LifecyclePostCustodyDisposition::AmbiguousInFlight,
            ScheduledTaskSupervisorFailureKind::SupervisorProtocolFault,
        )
    })
}
