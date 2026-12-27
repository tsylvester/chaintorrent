//! Read-only `InspectLock` and `InspectService` execution paths with bounded retry and deadline enforcement for [`super::invoke`].

use std::time::Duration;

use boundary_wrappers::idempotency_primitives::ExecutionStageIdempotencyKey;
use lifecycle_port::acceptance::LifecycleAcceptedForms;
use lifecycle_port::declaration::{
    LifecycleCommandProductReceiptParams, LifecycleCommandView, LifecycleFamilyInput,
    LifecycleFamilyOutput, LifecycleInspectionOperation, LifecycleLockOutcomeView,
    LifecycleLockStatus, LifecycleOperationKind, LifecycleOutcomeProduct,
    LifecycleOutcomeProductConstructorParams, LifecycleOutcomeView, LifecycleServiceCommandView,
    LifecycleServiceOutcomeView, SingleUseLifecycleAuthorizationProduct,
};
use lifecycle_port::error::{
    LifecycleError, LifecycleErrorSpec, LifecycleErrorVerifiedParams,
    LifecyclePreCustodyDisposition, LifecycleReceiptSlot, LifecycleVerifiedPreCustodyRefusalDetail,
};
use protocol_products::merkle_commitment::MerkleCodecKind;

use crate::error::{
    ScheduledTaskErrorSpec, ScheduledTaskErrorVerifiedParams, ScheduledTaskLifecycleError,
    ScheduledTaskSupervisorFailureKind,
};

use super::interface::ScheduledTaskLifecycleAdapter;
use super::invoke::supervisor_pre_err;
use super::lock_file::{LockFilesystemCallError, read_lock_file};
use super::telemetry::{emit_deadline_elapsed, emit_retry_ceiling_reached, emit_transient_retry};

fn map_fs_pre_err(
    operation: LifecycleOperationKind,
    err: LockFilesystemCallError,
    unconsumed_authorization: Option<SingleUseLifecycleAuthorizationProduct>,
) -> Box<LifecycleError> {
    match err {
        LockFilesystemCallError::Filesystem(fs_err) => Box::new(
            ScheduledTaskLifecycleError::new(ScheduledTaskErrorVerifiedParams {
                operation,
                spec: ScheduledTaskErrorSpec::PreCustodyFilesystem {
                    disposition: LifecyclePreCustodyDisposition::PreEffectFailure,
                    error: fs_err,
                    unconsumed_authorization,
                },
            })
            .into_lifecycle_error(),
        ),
        LockFilesystemCallError::ProtocolFault => supervisor_pre_err(
            operation,
            LifecyclePreCustodyDisposition::PreEffectFailure,
            ScheduledTaskSupervisorFailureKind::SupervisorProtocolFault,
            unconsumed_authorization,
        ),
    }
}

impl ScheduledTaskLifecycleAdapter {
    pub(super) async fn handle_read_only_inspection(
        &self,
        inspection_op: LifecycleInspectionOperation,
        idempotency_key: ExecutionStageIdempotencyKey,
        accepted_forms: &LifecycleAcceptedForms,
        input: LifecycleFamilyInput,
    ) -> Result<LifecycleFamilyOutput, Box<LifecycleError>> {
        let operation = accepted_forms.operation;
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

        let outcome_view = match (inspection_op, &cmd_view) {
            (
                LifecycleInspectionOperation::InspectLock,
                LifecycleCommandView::SingleInstanceLock(lock_cmd),
            ) => {
                let effective_deadline = self.settings.supervisor_deadline_millis();
                let record = read_lock_file(
                    self,
                    &lock_cmd.service_unit_id,
                    idempotency_key.into_stage_idempotency_key(),
                    effective_deadline,
                )
                .await
                .map_err(|err| map_fs_pre_err(operation, err, None))?;
                let now = self.supervisor.current_unix_millis();
                let (lock_status, owner_principal, fencing_token, observed_at) = match record {
                    Some(entry)
                        if entry.lease_expires_at_unix_millis > now
                            && entry.owner_matches(&lock_cmd.owner_principal) =>
                    {
                        let status = if entry.holder_instance_id == self.supervisor.instance_id() {
                            LifecycleLockStatus::HeldByCaller
                        } else {
                            LifecycleLockStatus::HeldByOtherInstance
                        };
                        (
                            status,
                            entry.owner_principal,
                            entry.fencing_token,
                            now.max(entry.acquired_at_unix_millis),
                        )
                    }
                    Some(_) | None => (
                        LifecycleLockStatus::Unlocked,
                        lock_cmd.owner_principal.clone(),
                        lock_cmd.fencing_token,
                        now,
                    ),
                };
                LifecycleOutcomeView::LockOutcome(LifecycleLockOutcomeView {
                    host_platform: lock_cmd.host_platform,
                    privilege_scope: lock_cmd.privilege_scope,
                    lock_scope: lock_cmd.lock_scope,
                    provisional: false,
                    owner_principal,
                    service_unit_id: lock_cmd.service_unit_id.clone(),
                    lock_status,
                    fencing_token,
                    observed_at_unix_millis: observed_at,
                })
            }
            (
                LifecycleInspectionOperation::InspectService,
                LifecycleCommandView::DaemonService(svc_cmd),
            ) => {
                let effective_deadline = self
                    .settings
                    .supervisor_deadline_millis()
                    .min(svc_cmd.operation_deadline_millis);
                let codec = accepted_forms
                    .binary_root_codec
                    .unwrap_or(svc_cmd.binary_commitment.form().codec_kind());
                let svc_view = self
                    .inspect_service_with_retries(operation, effective_deadline, svc_cmd, codec)
                    .await?;
                LifecycleOutcomeView::ServiceOutcome(svc_view)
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
        .map_err(|_| {
            supervisor_pre_err(
                operation,
                LifecyclePreCustodyDisposition::PreEffectFailure,
                ScheduledTaskSupervisorFailureKind::SupervisorProtocolFault,
                None,
            )
        })?;
        Ok(LifecycleFamilyOutput { outcome })
    }

    async fn inspect_service_with_retries(
        &self,
        operation: LifecycleOperationKind,
        effective_deadline_millis: u64,
        svc_cmd: &LifecycleServiceCommandView,
        codec: MerkleCodecKind,
    ) -> Result<LifecycleServiceOutcomeView, Box<LifecycleError>> {
        let max_retries = self.settings.max_retry_attempts();
        let initial_backoff = self.settings.initial_retry_backoff_millis();
        let max_backoff = self.settings.max_retry_backoff_millis();
        let deadline = Duration::from_millis(effective_deadline_millis);

        let result = tokio::time::timeout(deadline, async {
            let mut attempt: u32 = 0;
            let mut backoff_millis = initial_backoff;
            loop {
                let (transient_fault, stall_for_deadline) = self.supervisor.check_inspect_fault();
                if stall_for_deadline {
                    tokio::time::sleep(deadline.saturating_add(Duration::from_millis(50))).await;
                }
                if transient_fault {
                    if attempt >= max_retries {
                        emit_retry_ceiling_reached(operation, max_retries);
                        return Err(supervisor_pre_err(
                            operation,
                            LifecyclePreCustodyDisposition::PreEffectFailure,
                            ScheduledTaskSupervisorFailureKind::SupervisorUnavailable,
                            None,
                        ));
                    }
                    attempt = attempt.saturating_add(1);
                    emit_transient_retry(operation, attempt, max_retries, backoff_millis);
                    tokio::time::sleep(Duration::from_millis(backoff_millis)).await;
                    backoff_millis = backoff_millis.saturating_mul(2).min(max_backoff);
                    continue;
                }
                return self
                    .supervisor
                    .inspect_service(svc_cmd, codec)
                    .map_err(|_| {
                        supervisor_pre_err(
                            operation,
                            LifecyclePreCustodyDisposition::PreEffectFailure,
                            ScheduledTaskSupervisorFailureKind::SupervisorProtocolFault,
                            None,
                        )
                    });
            }
        })
        .await;

        match result {
            Ok(inner) => inner,
            Err(_) => {
                emit_deadline_elapsed(operation, effective_deadline_millis);
                Err(supervisor_pre_err(
                    operation,
                    LifecyclePreCustodyDisposition::PreEffectFailure,
                    ScheduledTaskSupervisorFailureKind::SupervisorDeadlineElapsed,
                    None,
                ))
            }
        }
    }
}
