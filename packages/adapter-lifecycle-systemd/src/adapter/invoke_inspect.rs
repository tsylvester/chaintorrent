//! Read-only `InspectLock` and `InspectService` execution with bounded retries and deadlines for [`super`].

use std::time::Duration;

use boundary_wrappers::idempotency_primitives::ExecutionStageIdempotencyKey;
use lifecycle_port::acceptance::LifecycleAcceptedForms;
use lifecycle_port::declaration::{
    LifecycleCommandProductReceiptParams, LifecycleCommandView, LifecycleFamilyInput,
    LifecycleFamilyOutput, LifecycleInspectionOperation, LifecycleLockOutcomeView,
    LifecycleLockScope, LifecycleLockStatus, LifecycleOutcomeProduct,
    LifecycleOutcomeProductConstructorParams, LifecycleOutcomeView, LifecycleServiceOutcomeView,
    LifecycleServiceRegistrationState, LifecycleServiceRuntimeState,
};
use lifecycle_port::error::{
    LifecycleDispositionNarrowing, LifecycleError, LifecycleErrorSpec,
    LifecycleErrorVerifiedParams, LifecyclePreCustodyDisposition, LifecycleReceiptSlot,
    LifecycleVerifiedPreCustodyRefusalDetail,
};
use protocol_products::merkle_commitment::{
    CtMerkle512Root, MerkleCodecKind, MerkleRootForm, MerkleRootProduct,
    MerkleRootProductConstructorParams, MerkleRootView,
};

use crate::error::{
    SystemdLifecycleError, SystemdLifecycleErrorCause, SystemdLifecycleErrorContext,
    SystemdLifecycleErrorContextParams, SystemdLifecycleErrorSpec,
    SystemdLifecycleErrorVerifiedParams, SystemdLifecycleOperationContext,
    SystemdSupervisorFailure, SystemdSupervisorFailureKind, SystemdSupervisorFailureParams,
    map_filesystem_disposition,
};

use super::codecs::{PersistedLockRecord, PersistedServiceRecord};
use super::fs_ops::{fs_read_optional, lock_rel_path, service_meta_rel_path};
use super::interface::{SYSTEMD_ADAPTER_TRACING_TARGET, SystemdLifecycleAdapter};
use super::supervisor::{SupervisorInspectRequest, SystemdUnitScopeKey};

pub(super) async fn handle_read_only_inspection(
    adapter: &SystemdLifecycleAdapter,
    inspection_op: LifecycleInspectionOperation,
    idempotency_key: ExecutionStageIdempotencyKey,
    accepted_forms: &LifecycleAcceptedForms,
    input: LifecycleFamilyInput,
) -> Result<LifecycleFamilyOutput, Box<LifecycleError>> {
    let base_ctx = |unit_name| {
        SystemdLifecycleErrorContext::new(SystemdLifecycleErrorContextParams {
            operation_context: SystemdLifecycleOperationContext::Inspection {
                operation: inspection_op,
                optional_idempotency_key: Some(idempotency_key),
            },
            optional_privilege_scope: Some(accepted_forms.privilege_scope),
            optional_lock_scope: Some(accepted_forms.lock_scope),
            optional_unit_name: unit_name,
        })
    };

    let cmd_view = match input
        .command
        .decode_receipt(LifecycleCommandProductReceiptParams {
            accepted_form: accepted_forms.accepted_command_form,
        }) {
        Ok(view) => view,
        Err(decl_err) => {
            return Err(Box::new(
                SystemdLifecycleError::new(SystemdLifecycleErrorVerifiedParams {
                    spec: SystemdLifecycleErrorSpec::PreCustody {
                        disposition: LifecyclePreCustodyDisposition::ValueRefusal,
                        context: base_ctx(None),
                        cause: SystemdLifecycleErrorCause::Declaration(Box::new(decl_err)),
                        unconsumed_authorization: input.authorization,
                    },
                })
                .into_lifecycle_error(),
            ));
        }
    };

    let now = adapter
        .supervisor
        .now_unix_millis(idempotency_key.issued_at_unix_millis());

    let outcome_view = match (inspection_op, &cmd_view) {
        (
            LifecycleInspectionOperation::InspectLock,
            LifecycleCommandView::SingleInstanceLock(lock_cmd),
        ) => {
            let unit_key = SystemdUnitScopeKey {
                privilege_scope: lock_cmd.privilege_scope,
                lock_scope: lock_cmd.lock_scope,
                principal_id_form: lock_cmd.owner_principal.form_descriptor(),
                service_unit_id: lock_cmd.service_unit_id.clone(),
            };
            let rel = lock_rel_path(&unit_key);
            let raw = fs_read_optional(adapter, idempotency_key, &rel)
                .await
                .map_err(|fs_err| {
                    map_inspect_fs_error(fs_err, base_ctx(Some(lock_cmd.service_unit_id.clone())))
                })?;

            let mut lock_status = LifecycleLockStatus::Unlocked;
            let mut observed_principal = lock_cmd.owner_principal.clone();
            let mut observed_token = lock_cmd.fencing_token;
            let mut observed_at = now;

            if let Some(bytes) = raw
                && let Some(record) = PersistedLockRecord::decode(&bytes)
            {
                if record.lease_expires_at_unix_millis <= now {
                    tracing::info!(
                        target: SYSTEMD_ADAPTER_TRACING_TARGET,
                        setting = "lock_lease_ttl_millis",
                        operation = inspection_op.name(),
                        "observed expired single-instance lock lease during inspection",
                    );
                } else {
                    let applies = match lock_cmd.lock_scope {
                        LifecycleLockScope::MachineSingleInstance => true,
                        LifecycleLockScope::UserPrincipalSingleInstance => {
                            record.owner_matches(&lock_cmd.owner_principal)
                        }
                    };
                    if applies {
                        lock_status = if record.holder_instance_id
                            == adapter.supervisor.holder_instance_id()
                        {
                            LifecycleLockStatus::HeldByCaller
                        } else {
                            LifecycleLockStatus::HeldByOtherInstance
                        };
                        observed_principal = record.owner_principal;
                        observed_token = record.fencing_token;
                        observed_at = now.max(record.acquired_at_unix_millis);
                    }
                }
            }

            LifecycleOutcomeView::LockOutcome(LifecycleLockOutcomeView {
                host_platform: lock_cmd.host_platform,
                privilege_scope: lock_cmd.privilege_scope,
                lock_scope: lock_cmd.lock_scope,
                provisional: false,
                owner_principal: observed_principal,
                service_unit_id: lock_cmd.service_unit_id.clone(),
                lock_status,
                fencing_token: observed_token,
                observed_at_unix_millis: observed_at,
            })
        }
        (
            LifecycleInspectionOperation::InspectService,
            LifecycleCommandView::DaemonService(svc_cmd),
        ) => {
            let unit_key = SystemdUnitScopeKey {
                privilege_scope: svc_cmd.privilege_scope,
                lock_scope: svc_cmd.lock_scope,
                principal_id_form: svc_cmd.owner_principal.form_descriptor(),
                service_unit_id: svc_cmd.service_unit_id.clone(),
            };
            let meta_rel = service_meta_rel_path(&unit_key);
            let raw_meta = fs_read_optional(adapter, idempotency_key, &meta_rel)
                .await
                .map_err(|fs_err| {
                    map_inspect_fs_error(fs_err, base_ctx(Some(svc_cmd.service_unit_id.clone())))
                })?;
            let persisted = raw_meta.and_then(|b| PersistedServiceRecord::decode(&b));

            let effective_deadline = adapter
                .settings
                .supervisor_deadline_millis()
                .min(svc_cmd.operation_deadline_millis);
            let sup_req = SupervisorInspectRequest {
                unit_key: unit_key.clone(),
                unit_name: format!(
                    "{}.{}",
                    adapter.settings.unit_namespace().as_str(),
                    svc_cmd.service_unit_id.as_str()
                ),
            };
            let sup_state = query_supervisor_with_retries(
                adapter,
                inspection_op,
                sup_req,
                effective_deadline,
                base_ctx(Some(svc_cmd.service_unit_id.clone())),
            )
            .await?;

            let codec = accepted_forms
                .binary_root_codec
                .unwrap_or(svc_cmd.binary_commitment.form().codec_kind());
            let wedged = adapter.supervisor.is_wedged_unit(&unit_key);

            let svc_outcome = match persisted {
                Some(rec) => {
                    let registration_state =
                        sup_state.map_or(rec.registration_state, |s| s.registration_state);
                    let runtime_state = if wedged {
                        LifecycleServiceRuntimeState::Failed
                    } else {
                        sup_state.map_or(rec.runtime_state, |s| s.runtime_state)
                    };
                    let active_binary_commitment = match rec.active_binary_root {
                        Some(ct_root) => Some(encode_ct_root(
                            ct_root,
                            codec,
                            base_ctx(Some(svc_cmd.service_unit_id.clone())),
                        )?),
                        None => None,
                    };
                    LifecycleServiceOutcomeView {
                        host_platform: svc_cmd.host_platform,
                        privilege_scope: svc_cmd.privilege_scope,
                        lock_scope: svc_cmd.lock_scope,
                        provisional: false,
                        owner_principal: rec.owner_principal,
                        service_unit_id: svc_cmd.service_unit_id.clone(),
                        compatibility_suite_id: rec.compatibility_suite_id,
                        binary_root_codec: codec,
                        registration_state,
                        runtime_state,
                        restart_policy: rec.restart_policy,
                        active_binary_commitment,
                        fencing_token: rec.observed_fencing_token,
                        observed_at_unix_millis: now.max(rec.updated_at_unix_millis),
                    }
                }
                None => LifecycleServiceOutcomeView {
                    host_platform: svc_cmd.host_platform,
                    privilege_scope: svc_cmd.privilege_scope,
                    lock_scope: svc_cmd.lock_scope,
                    provisional: false,
                    owner_principal: svc_cmd.owner_principal.clone(),
                    service_unit_id: svc_cmd.service_unit_id.clone(),
                    compatibility_suite_id: svc_cmd.compatibility_suite_id.clone(),
                    binary_root_codec: codec,
                    registration_state: sup_state
                        .map_or(LifecycleServiceRegistrationState::NotInstalled, |s| {
                            s.registration_state
                        }),
                    runtime_state: if wedged {
                        LifecycleServiceRuntimeState::Failed
                    } else {
                        sup_state.map_or(LifecycleServiceRuntimeState::Stopped, |s| s.runtime_state)
                    },
                    restart_policy: svc_cmd.restart_policy,
                    active_binary_commitment: None,
                    fencing_token: svc_cmd.fencing_token,
                    observed_at_unix_millis: now,
                },
            };
            LifecycleOutcomeView::ServiceOutcome(svc_outcome)
        }
        (LifecycleInspectionOperation::InspectLock, LifecycleCommandView::DaemonService(_))
        | (
            LifecycleInspectionOperation::InspectService,
            LifecycleCommandView::SingleInstanceLock(_),
        ) => {
            return Err(Box::new(LifecycleError::new(
                LifecycleErrorVerifiedParams {
                    spec: LifecycleErrorSpec::PreCustodyRefusal {
                        disposition: LifecyclePreCustodyDisposition::ValueRefusal,
                        detail: LifecycleVerifiedPreCustodyRefusalDetail::ReceiptFormRefusal {
                            expected_slot: LifecycleReceiptSlot::Command,
                        },
                        unconsumed_authorization: None,
                    },
                },
            )));
        }
    };

    let outcome = LifecycleOutcomeProduct::try_new(LifecycleOutcomeProductConstructorParams {
        form_descriptor: accepted_forms.computed_outcome_form,
        view: outcome_view,
    })
    .map_err(|decl_err| {
        Box::new(
            SystemdLifecycleError::new(SystemdLifecycleErrorVerifiedParams {
                spec: SystemdLifecycleErrorSpec::PreCustody {
                    disposition: LifecyclePreCustodyDisposition::PreEffectFailure,
                    context: base_ctx(None),
                    cause: SystemdLifecycleErrorCause::Declaration(Box::new(decl_err)),
                    unconsumed_authorization: None,
                },
            })
            .into_lifecycle_error(),
        )
    })?;

    Ok(LifecycleFamilyOutput { outcome })
}

async fn query_supervisor_with_retries(
    adapter: &SystemdLifecycleAdapter,
    inspection_op: LifecycleInspectionOperation,
    req: SupervisorInspectRequest,
    effective_deadline_millis: u64,
    context: SystemdLifecycleErrorContext,
) -> Result<Option<super::supervisor::SupervisorServiceState>, Box<LifecycleError>> {
    let max_retries = adapter.settings.max_retry_attempts();
    let base_backoff = adapter.settings.retry_base_backoff_millis().unwrap_or(50);
    let max_backoff = adapter
        .settings
        .retry_max_backoff_millis()
        .unwrap_or(base_backoff);

    let mut attempt: u8 = 0;
    loop {
        let timed = tokio::time::timeout(
            Duration::from_millis(effective_deadline_millis),
            adapter.supervisor.inspect_service(req.clone()),
        )
        .await;

        let failure = match timed {
            Ok(Ok(state)) => return Ok(state),
            Ok(Err(sup_err)) => sup_err,
            Err(_) => {
                tracing::warn!(
                    target: SYSTEMD_ADAPTER_TRACING_TARGET,
                    setting = "supervisor_deadline_millis",
                    operation = inspection_op.name(),
                    "systemd supervisor inspection deadline elapsed",
                );
                SystemdSupervisorFailure::new(SystemdSupervisorFailureParams {
                    kind: SystemdSupervisorFailureKind::OperationTimedOut,
                    optional_unit_state: None,
                    optional_exit_code: None,
                })
            }
        };

        let retryable = matches!(
            failure.kind(),
            SystemdSupervisorFailureKind::SupervisorUnavailable
                | SystemdSupervisorFailureKind::OperationTimedOut
        );
        if retryable && attempt < max_retries {
            let shift = u32::from(attempt).min(16);
            let backoff = base_backoff.saturating_mul(1_u64 << shift).min(max_backoff);
            attempt = attempt.saturating_add(1);
            tracing::warn!(
                target: SYSTEMD_ADAPTER_TRACING_TARGET,
                setting = "max_retry_attempts",
                retry_base_backoff_millis = base_backoff,
                retry_max_backoff_millis = max_backoff,
                attempt,
                operation = inspection_op.name(),
                "retrying systemd supervisor inspection after transient failure",
            );
            tokio::time::sleep(Duration::from_millis(backoff)).await;
            continue;
        }

        let disposition = match failure.kind() {
            SystemdSupervisorFailureKind::PrivilegeDenied => {
                LifecyclePreCustodyDisposition::ValueRefusal
            }
            SystemdSupervisorFailureKind::UnitNotFound
            | SystemdSupervisorFailureKind::UnitAlreadyExists
            | SystemdSupervisorFailureKind::SupervisorUnavailable
            | SystemdSupervisorFailureKind::OperationTimedOut
            | SystemdSupervisorFailureKind::SingleInstanceLockHeld
            | SystemdSupervisorFailureKind::UnitStateTransitionRejected
            | SystemdSupervisorFailureKind::JournalDiagnosticUnavailable => {
                LifecyclePreCustodyDisposition::PreEffectFailure
            }
        };
        return Err(Box::new(
            SystemdLifecycleError::new(SystemdLifecycleErrorVerifiedParams {
                spec: SystemdLifecycleErrorSpec::PreCustody {
                    disposition,
                    context,
                    cause: SystemdLifecycleErrorCause::Supervisor(failure),
                    unconsumed_authorization: None,
                },
            })
            .into_lifecycle_error(),
        ));
    }
}

fn map_inspect_fs_error(
    fs_err: Box<filesystem_port::error::FilesystemError>,
    context: SystemdLifecycleErrorContext,
) -> Box<LifecycleError> {
    let disposition = match map_filesystem_disposition(fs_err.disposition()).into_narrowing() {
        LifecycleDispositionNarrowing::PreCustody(pre) => pre,
        LifecycleDispositionNarrowing::AfterCustodyHandoff(_) => {
            LifecyclePreCustodyDisposition::PreEffectFailure
        }
    };
    Box::new(
        SystemdLifecycleError::new(SystemdLifecycleErrorVerifiedParams {
            spec: SystemdLifecycleErrorSpec::PreCustody {
                disposition,
                context,
                cause: SystemdLifecycleErrorCause::Filesystem(fs_err),
                unconsumed_authorization: None,
            },
        })
        .into_lifecycle_error(),
    )
}

fn encode_ct_root(
    ct_root: CtMerkle512Root,
    codec_kind: MerkleCodecKind,
    context: SystemdLifecycleErrorContext,
) -> Result<MerkleRootProduct, Box<LifecycleError>> {
    MerkleRootProduct::try_new(MerkleRootProductConstructorParams {
        form: MerkleRootForm::PlaintextPublic { codec_kind },
        view: MerkleRootView::PlaintextPublic {
            root: ct_root.into_merkle_root(),
        },
    })
    .map_err(|err| {
        Box::new(
            SystemdLifecycleError::new(SystemdLifecycleErrorVerifiedParams {
                spec: SystemdLifecycleErrorSpec::PreCustody {
                    disposition: LifecyclePreCustodyDisposition::PreEffectFailure,
                    context,
                    cause: SystemdLifecycleErrorCause::Declaration(Box::new(
                        lifecycle_port::declaration::LifecycleDeclarationError::MerkleCommitment(
                            err,
                        ),
                    )),
                    unconsumed_authorization: None,
                },
            })
            .into_lifecycle_error(),
        )
    })
}
