//! Host lock and Linux `systemd` daemon service mutation execution helpers for [`super::invoke_mutate`].

use std::time::Duration;

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, FencingTokenComparison, ObservedSettlementFactKind,
};
use lifecycle_port::acceptance::LifecycleAcceptedForms;
use lifecycle_port::declaration::{
    LifecycleFinalityMode, LifecycleLockCommandView, LifecycleLockOutcomeView, LifecycleLockScope,
    LifecycleLockStatus, LifecycleOperationKind, LifecycleOutcomeProduct,
    LifecycleOutcomeProductConstructorParams, LifecycleOutcomeView, LifecycleServiceCommandView,
    LifecycleServiceOutcomeView, LifecycleServiceRegistrationState, LifecycleServiceRuntimeState,
    LifecycleTargetKind,
};
use lifecycle_port::error::{LifecycleError, LifecyclePostCustodyDisposition};

use crate::error::{
    SystemdLifecycleError, SystemdLifecycleErrorCause, SystemdLifecycleErrorSpec,
    SystemdLifecycleErrorVerifiedParams, SystemdSupervisorFailure, SystemdSupervisorFailureKind,
    SystemdSupervisorFailureParams, SystemdUnitDiagnosticState,
};

use super::codecs::{PersistedLockRecord, PersistedServiceRecord};
use super::fs_ops::{
    fs_read_optional, fs_remove_entry, fs_write_atomic, lock_rel_path, provisional_meta_rel_path,
    service_meta_rel_path, unit_rel_path,
};
use super::interface::{SYSTEMD_ADAPTER_TRACING_TARGET, SystemdLifecycleAdapter};
use super::invoke_mutate::{
    ActiveLease, ConflictObservation, MutationStep, build_mutation_context,
};
use super::invoke_service_helpers::{
    UnitFsStepParams, apply_unit_filesystem_step, check_strict_service_prerequisite,
    extract_ct_merkle_root, post_custody_fs_err,
};
use super::store_helpers::encode_observed_fact_bytes;
use super::supervisor::{SupervisorActionRequest, SystemdUnitScopeKey, render_systemd_unit_file};

pub(super) struct ServiceMutationContext<'a> {
    pub(super) operation: LifecycleOperationKind,
    pub(super) finality_mode: Option<LifecycleFinalityMode>,
    pub(super) idempotency_key: ExecutionStageIdempotencyKey,
    pub(super) now_unix_millis: u64,
    pub(super) accepted_forms: &'a LifecycleAcceptedForms,
    pub(super) lease: &'a ActiveLease,
    pub(super) svc_cmd: &'a LifecycleServiceCommandView,
}

pub(super) async fn execute_lock_mutation(
    adapter: &SystemdLifecycleAdapter,
    operation: LifecycleOperationKind,
    idempotency_key: ExecutionStageIdempotencyKey,
    now: u64,
    accepted_forms: &LifecycleAcceptedForms,
    lease: &ActiveLease,
    lock_cmd: &LifecycleLockCommandView,
) -> Result<MutationStep, Box<LifecycleError>> {
    let unit_key = SystemdUnitScopeKey {
        privilege_scope: lock_cmd.privilege_scope,
        lock_scope: lock_cmd.lock_scope,
        principal_id_form: lock_cmd.owner_principal.form_descriptor(),
        service_unit_id: lock_cmd.service_unit_id.clone(),
    };
    let rel = lock_rel_path(&unit_key);
    let ctx = || {
        build_mutation_context(
            operation,
            idempotency_key,
            Some(lease.active_fencing_token),
            accepted_forms,
            Some(lock_cmd.service_unit_id.clone()),
        )
    };

    let existing_raw = fs_read_optional(adapter, idempotency_key, &rel)
        .await
        .map_err(|fs_err| post_custody_fs_err(fs_err, ctx()))?;

    if let Some(bytes) = existing_raw
        && let Some(existing) = PersistedLockRecord::decode(&bytes)
        && existing.lease_expires_at_unix_millis > now
    {
        let held_by_other = existing.holder_instance_id != adapter.supervisor.holder_instance_id();
        let applies = match lock_cmd.lock_scope {
            LifecycleLockScope::MachineSingleInstance => true,
            LifecycleLockScope::UserPrincipalSingleInstance => {
                existing.owner_matches(&lock_cmd.owner_principal)
            }
        };
        if held_by_other && applies {
            return Ok(MutationStep::SettledConflict(ConflictObservation {
                fact_kind: ObservedSettlementFactKind::CounterpartyStateOccupied,
                observed_at_unix_millis: now.max(existing.acquired_at_unix_millis),
                observed_fact_bytes: encode_observed_fact_bytes(
                    operation,
                    LifecycleTargetKind::SingleInstanceLock,
                    LifecycleLockStatus::HeldByOtherInstance.wire_code(),
                    0_u8,
                    existing.fencing_token,
                ),
                supervisor_failure: SystemdSupervisorFailure::new(SystemdSupervisorFailureParams {
                    kind: SystemdSupervisorFailureKind::SingleInstanceLockHeld,
                    optional_unit_state: None,
                    optional_exit_code: None,
                }),
            }));
        }
    }

    let provisional = accepted_forms.computed_outcome_form.is_provisional();
    let lock_status = match operation {
        LifecycleOperationKind::AcquireLock => {
            let effective_ttl = lock_cmd
                .lease_ttl_millis
                .min(adapter.settings.lock_lease_ttl_millis());
            let Some(lease_expires_at_unix_millis) = now.checked_add(effective_ttl) else {
                tracing::warn!(
                    target: SYSTEMD_ADAPTER_TRACING_TARGET,
                    setting = "supervisor_deadline_millis",
                    operation = operation.name(),
                    "single-instance lock lease expiry arithmetic overflowed",
                );
                return Err(Box::new(
                    SystemdLifecycleError::new(SystemdLifecycleErrorVerifiedParams {
                        spec: SystemdLifecycleErrorSpec::PostCustody {
                            disposition: LifecyclePostCustodyDisposition::AmbiguousInFlight,
                            context: ctx(),
                            cause: SystemdLifecycleErrorCause::Supervisor(
                                SystemdSupervisorFailure::new(SystemdSupervisorFailureParams {
                                    kind: SystemdSupervisorFailureKind::OperationTimedOut,
                                    optional_unit_state: None,
                                    optional_exit_code: None,
                                }),
                            ),
                        },
                    })
                    .into_lifecycle_error(),
                ));
            };
            let record = PersistedLockRecord {
                holder_instance_id: adapter.supervisor.holder_instance_id(),
                owner_principal: lock_cmd.owner_principal.clone(),
                fencing_token: lease.active_fencing_token,
                acquired_at_unix_millis: now,
                lease_expires_at_unix_millis,
                provisional,
            };
            let encoded = record.encode();
            let _ =
                fs_remove_entry(adapter, idempotency_key, lease.active_fencing_token, &rel).await;
            let _ = fs_write_atomic(
                adapter,
                idempotency_key,
                lease.active_fencing_token,
                &rel,
                encoded.to_vec(),
                false,
            )
            .await
            .map_err(|fs_err| post_custody_fs_err(fs_err, ctx()))?;
            LifecycleLockStatus::HeldByCaller
        }
        LifecycleOperationKind::ReleaseLock => {
            fs_remove_entry(adapter, idempotency_key, lease.active_fencing_token, &rel)
                .await
                .map_err(|fs_err| post_custody_fs_err(fs_err, ctx()))?;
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

    let outcome = LifecycleOutcomeProduct::try_new(LifecycleOutcomeProductConstructorParams {
        form_descriptor: accepted_forms.computed_outcome_form,
        view: LifecycleOutcomeView::LockOutcome(LifecycleLockOutcomeView {
            host_platform: lock_cmd.host_platform,
            privilege_scope: lock_cmd.privilege_scope,
            lock_scope: lock_cmd.lock_scope,
            provisional,
            owner_principal: lock_cmd.owner_principal.clone(),
            service_unit_id: lock_cmd.service_unit_id.clone(),
            lock_status,
            fencing_token: lease.active_fencing_token,
            observed_at_unix_millis: now,
        }),
    })
    .map_err(|decl_err| {
        Box::new(
            SystemdLifecycleError::new(SystemdLifecycleErrorVerifiedParams {
                spec: SystemdLifecycleErrorSpec::PostCustody {
                    disposition: LifecyclePostCustodyDisposition::AmbiguousInFlight,
                    context: ctx(),
                    cause: SystemdLifecycleErrorCause::Declaration(Box::new(decl_err)),
                },
            })
            .into_lifecycle_error(),
        )
    })?;

    Ok(MutationStep::Applied(outcome))
}

pub(super) async fn execute_service_mutation(
    adapter: &SystemdLifecycleAdapter,
    input: ServiceMutationContext<'_>,
) -> Result<MutationStep, Box<LifecycleError>> {
    let operation = input.operation;
    let idempotency_key = input.idempotency_key;
    let now = input.now_unix_millis;
    let accepted_forms = input.accepted_forms;
    let lease = input.lease;
    let svc_cmd = input.svc_cmd;

    let unit_key = SystemdUnitScopeKey {
        privilege_scope: svc_cmd.privilege_scope,
        lock_scope: svc_cmd.lock_scope,
        principal_id_form: svc_cmd.owner_principal.form_descriptor(),
        service_unit_id: svc_cmd.service_unit_id.clone(),
    };
    let ctx = || {
        build_mutation_context(
            operation,
            idempotency_key,
            Some(lease.active_fencing_token),
            accepted_forms,
            Some(svc_cmd.service_unit_id.clone()),
        )
    };
    let meta_rel = service_meta_rel_path(&unit_key);
    let unit_rel = unit_rel_path(&unit_key);
    let prov_rel = provisional_meta_rel_path(&unit_key);

    let existing = fs_read_optional(adapter, idempotency_key, &meta_rel)
        .await
        .map_err(|fs_err| post_custody_fs_err(fs_err, ctx()))?
        .and_then(|b| PersistedServiceRecord::decode(&b));

    let wedged = adapter.supervisor.is_wedged_unit(&unit_key);
    let effective_runtime = if wedged {
        LifecycleServiceRuntimeState::Failed
    } else {
        existing
            .as_ref()
            .map_or(LifecycleServiceRuntimeState::Stopped, |e| e.runtime_state)
    };
    let effective_reg = existing
        .as_ref()
        .map_or(LifecycleServiceRegistrationState::NotInstalled, |e| {
            e.registration_state
        });
    let observed_token = existing
        .as_ref()
        .map_or(svc_cmd.fencing_token, |e| e.observed_fencing_token);
    let observed_at = existing
        .as_ref()
        .map_or(now, |e| now.max(e.updated_at_unix_millis));

    let transitional_conflict = matches!(
        effective_runtime,
        LifecycleServiceRuntimeState::Starting | LifecycleServiceRuntimeState::Stopping
    );
    let failed_conflict = effective_runtime == LifecycleServiceRuntimeState::Failed
        && matches!(
            operation,
            LifecycleOperationKind::InstallService
                | LifecycleOperationKind::StartService
                | LifecycleOperationKind::StopService
                | LifecycleOperationKind::EnableService
                | LifecycleOperationKind::FinalizeService
        );
    if transitional_conflict || failed_conflict {
        return Ok(MutationStep::SettledConflict(ConflictObservation {
            fact_kind: ObservedSettlementFactKind::CounterpartyStateOccupied,
            observed_at_unix_millis: observed_at,
            observed_fact_bytes: encode_observed_fact_bytes(
                operation,
                LifecycleTargetKind::DaemonService,
                effective_reg.wire_code(),
                effective_runtime.wire_code(),
                observed_token,
            ),
            supervisor_failure: SystemdSupervisorFailure::new(SystemdSupervisorFailureParams {
                kind: SystemdSupervisorFailureKind::UnitStateTransitionRejected,
                optional_unit_state: Some(SystemdUnitDiagnosticState::Failed),
                optional_exit_code: None,
            }),
        }));
    }

    if adapter.supervisor.strict_unit_prerequisite() {
        if let Some(ref rec) = existing
            && svc_cmd
                .fencing_token
                .compare_to_grant(rec.observed_fencing_token)
                == FencingTokenComparison::Superseded
        {
            return Ok(MutationStep::SettledConflict(ConflictObservation {
                fact_kind: ObservedSettlementFactKind::CounterpartyStateOccupied,
                observed_at_unix_millis: observed_at,
                observed_fact_bytes: encode_observed_fact_bytes(
                    operation,
                    LifecycleTargetKind::DaemonService,
                    rec.registration_state.wire_code(),
                    effective_runtime.wire_code(),
                    rec.observed_fencing_token,
                ),
                supervisor_failure: SystemdSupervisorFailure::new(SystemdSupervisorFailureParams {
                    kind: SystemdSupervisorFailureKind::UnitStateTransitionRejected,
                    optional_unit_state: None,
                    optional_exit_code: None,
                }),
            }));
        }

        if let Some(conflict) = check_strict_service_prerequisite(
            operation,
            input.finality_mode,
            effective_reg,
            effective_runtime,
            observed_token,
            observed_at,
        ) {
            return Ok(MutationStep::SettledConflict(conflict));
        }
    }

    let codec = accepted_forms
        .binary_root_codec
        .unwrap_or(svc_cmd.binary_commitment.form().codec_kind());
    let ct_root =
        extract_ct_merkle_root(&svc_cmd.binary_commitment, codec).map_err(|decl_err| {
            SystemdLifecycleError::new(SystemdLifecycleErrorVerifiedParams {
                spec: SystemdLifecycleErrorSpec::PostCustody {
                    disposition: LifecyclePostCustodyDisposition::AmbiguousInFlight,
                    context: ctx(),
                    cause: SystemdLifecycleErrorCause::Declaration(Box::new(decl_err)),
                },
            })
            .into_lifecycle_error()
        })?;

    let provisional = accepted_forms.computed_outcome_form.is_provisional();
    let (unit_bytes, clamped_grace) = render_systemd_unit_file(
        &adapter.settings,
        &svc_cmd.service_unit_id,
        svc_cmd.restart_policy,
        svc_cmd.operation_deadline_millis,
    );
    if clamped_grace {
        tracing::info!(
            target: SYSTEMD_ADAPTER_TRACING_TARGET,
            setting = "systemctl_shutdown_grace_millis",
            operation = operation.name(),
            "clamped systemd unit TimeoutStopSec to systemctl_shutdown_grace_millis",
        );
    }

    apply_unit_filesystem_step(
        adapter,
        UnitFsStepParams {
            operation,
            finality_mode: input.finality_mode,
            idempotency_key,
            fencing_token: lease.active_fencing_token,
            unit_rel: &unit_rel,
            prov_rel: &prov_rel,
            unit_bytes: unit_bytes.to_vec(),
        },
        &ctx,
    )
    .await?;

    let effective_deadline = adapter
        .settings
        .supervisor_deadline_millis()
        .min(svc_cmd.operation_deadline_millis);
    let action_req = SupervisorActionRequest {
        operation,
        unit_key,
        unit_name: format!(
            "{}.{}",
            adapter.settings.unit_namespace().as_str(),
            svc_cmd.service_unit_id.as_str()
        ),
        enable_on_boot: svc_cmd.enable_on_boot,
        provisional,
    };
    let timed = tokio::time::timeout(
        Duration::from_millis(effective_deadline),
        adapter.supervisor.execute_service_action(action_req),
    )
    .await;
    let sup_state = match timed {
        Ok(Ok(state)) => state,
        Ok(Err(sup_err)) => {
            return Err(Box::new(
                SystemdLifecycleError::new(SystemdLifecycleErrorVerifiedParams {
                    spec: SystemdLifecycleErrorSpec::PostCustody {
                        disposition: LifecyclePostCustodyDisposition::AmbiguousInFlight,
                        context: ctx(),
                        cause: SystemdLifecycleErrorCause::Supervisor(sup_err),
                    },
                })
                .into_lifecycle_error(),
            ));
        }
        Err(_) => {
            tracing::warn!(
                target: SYSTEMD_ADAPTER_TRACING_TARGET,
                setting = "supervisor_deadline_millis",
                operation = operation.name(),
                "systemd supervisor mutation deadline elapsed",
            );
            return Err(Box::new(
                SystemdLifecycleError::new(SystemdLifecycleErrorVerifiedParams {
                    spec: SystemdLifecycleErrorSpec::PostCustody {
                        disposition: LifecyclePostCustodyDisposition::AmbiguousInFlight,
                        context: ctx(),
                        cause: SystemdLifecycleErrorCause::Supervisor(
                            SystemdSupervisorFailure::new(SystemdSupervisorFailureParams {
                                kind: SystemdSupervisorFailureKind::OperationTimedOut,
                                optional_unit_state: None,
                                optional_exit_code: None,
                            }),
                        ),
                    },
                })
                .into_lifecycle_error(),
            ));
        }
    };

    let active_binary_commitment = match operation {
        LifecycleOperationKind::CompensateService | LifecycleOperationKind::RemoveService => {
            let _ = fs_remove_entry(
                adapter,
                idempotency_key,
                lease.active_fencing_token,
                &meta_rel,
            )
            .await;
            None
        }
        LifecycleOperationKind::InstallService
        | LifecycleOperationKind::FinalizeService
        | LifecycleOperationKind::EnableService
        | LifecycleOperationKind::StartService
        | LifecycleOperationKind::RestartService
        | LifecycleOperationKind::StopService
        | LifecycleOperationKind::AcquireLock
        | LifecycleOperationKind::ReleaseLock
        | LifecycleOperationKind::InspectLock
        | LifecycleOperationKind::InspectService => {
            let meta_rec = PersistedServiceRecord {
                owner_principal: svc_cmd.owner_principal.clone(),
                compatibility_suite_id: svc_cmd.compatibility_suite_id.clone(),
                registration_state: sup_state.registration_state,
                runtime_state: sup_state.runtime_state,
                restart_policy: svc_cmd.restart_policy,
                active_binary_root: Some(ct_root),
                observed_fencing_token: lease.active_fencing_token,
                updated_at_unix_millis: now,
            };
            let encoded = meta_rec.encode();
            let _ = fs_remove_entry(
                adapter,
                idempotency_key,
                lease.active_fencing_token,
                &meta_rel,
            )
            .await;
            let _ = fs_write_atomic(
                adapter,
                idempotency_key,
                lease.active_fencing_token,
                &meta_rel,
                encoded.to_vec(),
                false,
            )
            .await
            .map_err(|fs_err| post_custody_fs_err(fs_err, ctx()))?;
            Some(svc_cmd.binary_commitment.clone())
        }
    };

    let outcome = LifecycleOutcomeProduct::try_new(LifecycleOutcomeProductConstructorParams {
        form_descriptor: accepted_forms.computed_outcome_form,
        view: LifecycleOutcomeView::ServiceOutcome(LifecycleServiceOutcomeView {
            host_platform: svc_cmd.host_platform,
            privilege_scope: svc_cmd.privilege_scope,
            lock_scope: svc_cmd.lock_scope,
            provisional,
            owner_principal: svc_cmd.owner_principal.clone(),
            service_unit_id: svc_cmd.service_unit_id.clone(),
            compatibility_suite_id: svc_cmd.compatibility_suite_id.clone(),
            binary_root_codec: codec,
            registration_state: sup_state.registration_state,
            runtime_state: sup_state.runtime_state,
            restart_policy: svc_cmd.restart_policy,
            active_binary_commitment,
            fencing_token: lease.active_fencing_token,
            observed_at_unix_millis: now,
        }),
    })
    .map_err(|decl_err| {
        Box::new(
            SystemdLifecycleError::new(SystemdLifecycleErrorVerifiedParams {
                spec: SystemdLifecycleErrorSpec::PostCustody {
                    disposition: LifecyclePostCustodyDisposition::AmbiguousInFlight,
                    context: ctx(),
                    cause: SystemdLifecycleErrorCause::Declaration(Box::new(decl_err)),
                },
            })
            .into_lifecycle_error(),
        )
    })?;

    Ok(MutationStep::Applied(outcome))
}
