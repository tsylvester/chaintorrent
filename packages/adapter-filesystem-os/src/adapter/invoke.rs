//! [`OsFilesystemAdapter::try_new`], read-only inspectors, secret-free `Debug`, and [`IFilesystemPort::invoke`] async orchestration over `tokio::task::spawn_blocking` and `tokio::time::timeout` for [`super`].

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use boundary_wrappers::single_use_wrapper::SingleUseCommitMode;
use filesystem_port::declaration::{FilesystemDeclaration, FilesystemOperationKind};
use filesystem_port::error::{FilesystemPostCustodyDisposition, FilesystemPreCustodyDisposition};
use filesystem_port::port::{
    FilesystemOutput, FilesystemOutputParams, FilesystemPortCallFuture, FilesystemPortCallParams,
    FilesystemPortCallPayload, IFilesystemPort,
};

use crate::error::{
    OsFilesystemError, OsFilesystemErrorNewParams, OsFilesystemFailureDetail, OsFilesystemPhase,
    OsFilesystemTypedDisposition,
};
use crate::settings::OsFilesystemSettings;

use super::blocking_types::{
    BlockingFailureDisposition, BlockingOperationPlan, CancellationDropGuard, InstrumentedFuture,
    MutationGate,
};
use super::intake::validate_invoke_intake;
use super::interface::{
    OS_FILESYSTEM_ADAPTER_MEMBER_IDENTIFIER, OsFilesystemAdapter,
    OsFilesystemAdapterConstructorParams, OsFilesystemAdapterTryNewReturn,
};
use super::ops_dir_read::{
    EnsureDirBlockingParams, ReadEntryBlockingParams, execute_ensure_scoped_directory,
    execute_read_committed_entry,
};
use super::ops_lifecycle::{
    CompensateProvisionalBlockingParams, FinalizeProvisionalBlockingParams,
    RemoveEntryBlockingParams, execute_compensate_provisional_write,
    execute_finalize_provisional_write, execute_remove_scoped_entry,
};
use super::ops_write::{FreshAtomicWriteBlockingParams, execute_fresh_atomic_write};
use super::ops_write_resume::{ResumeAtomicWriteBlockingParams, execute_resume_atomic_write};
use super::telemetry_and_errors::{
    build_operation_output, commit_optional_single_use_token, emit_err_outcome_event,
    emit_ok_outcome_event, emit_setting_event, lift_os_post_custody_error,
    lift_os_pre_custody_error, package_stage_recovered_inputs,
};

impl OsFilesystemAdapter {
    /// Validates holder-scope and operational-ceiling alignment and constructs [`OsFilesystemAdapter`] with zero operating-system I/O (`SI-05`, `PR-04`).
    pub fn try_new(
        params: OsFilesystemAdapterConstructorParams,
    ) -> OsFilesystemAdapterTryNewReturn {
        Self::try_new_with_lock(params, Arc::new(Mutex::new(())))
    }

    pub(super) fn try_new_with_lock(
        params: OsFilesystemAdapterConstructorParams,
        coordination_lock: Arc<Mutex<()>>,
    ) -> OsFilesystemAdapterTryNewReturn {
        let adapter_scope = params.settings.holder_scope();
        let requested_scope = params.declaration.holder_scope();
        if requested_scope != adapter_scope {
            return Err(OsFilesystemError::new(OsFilesystemErrorNewParams {
                holder_scope: adapter_scope,
                operation_kind: FilesystemOperationKind::EnsureScopedDirectory,
                typed_disposition: OsFilesystemTypedDisposition::PreCustody {
                    disposition: FilesystemPreCustodyDisposition::ValueRefusal,
                    optional_recovered_inputs: None,
                },
                detail: OsFilesystemFailureDetail::HolderScopeMismatch {
                    adapter_scope,
                    requested_scope,
                },
            }));
        }
        if params.declaration.max_supported_io_bytes() > params.settings.max_io_bytes() {
            return Err(OsFilesystemError::new(OsFilesystemErrorNewParams {
                holder_scope: adapter_scope,
                operation_kind: FilesystemOperationKind::EnsureScopedDirectory,
                typed_disposition: OsFilesystemTypedDisposition::PreCustody {
                    disposition: FilesystemPreCustodyDisposition::ValueRefusal,
                    optional_recovered_inputs: None,
                },
                detail: OsFilesystemFailureDetail::WritePayloadExceedsMaxIo {
                    actual_bytes: params.declaration.max_supported_io_bytes(),
                    max_io_bytes: params.settings.max_io_bytes(),
                },
            }));
        }
        if params.declaration.max_supported_deadline_millis()
            > params.settings.call_deadline_millis()
        {
            return Err(OsFilesystemError::new(OsFilesystemErrorNewParams {
                holder_scope: adapter_scope,
                operation_kind: FilesystemOperationKind::EnsureScopedDirectory,
                typed_disposition: OsFilesystemTypedDisposition::PreCustody {
                    disposition: FilesystemPreCustodyDisposition::ValueRefusal,
                    optional_recovered_inputs: None,
                },
                detail: OsFilesystemFailureDetail::CallDeadlineExceeded {
                    deadline_millis: params.settings.call_deadline_millis(),
                    phase: OsFilesystemPhase::DeadlineEnforcement,
                },
            }));
        }
        Ok(Self {
            settings: params.settings,
            declaration: params.declaration,
            coordination_lock,
        })
    }

    /// Borrows this adapter's validated holder-scoped [`OsFilesystemSettings`].
    #[must_use]
    pub const fn settings(&self) -> &OsFilesystemSettings {
        &self.settings
    }

    /// Borrows this adapter's least-authority [`FilesystemDeclaration`].
    #[must_use]
    pub const fn declaration(&self) -> &FilesystemDeclaration {
        &self.declaration
    }
}

impl std::fmt::Debug for OsFilesystemAdapter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OsFilesystemAdapter")
            .field(
                "member_identifier",
                &OS_FILESYSTEM_ADAPTER_MEMBER_IDENTIFIER.name(),
            )
            .field("holder_scope", &self.settings.holder_scope().name())
            .field(
                "call_deadline_millis",
                &self.settings.call_deadline_millis(),
            )
            .field("max_io_bytes", &self.settings.max_io_bytes())
            .field("declaration", &self.declaration)
            .finish()
    }
}

fn elapsed_micros_u64(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX)
}

impl IFilesystemPort for OsFilesystemAdapter {
    fn invoke<'a>(
        &'a self,
        params: FilesystemPortCallParams,
        payload: FilesystemPortCallPayload,
    ) -> FilesystemPortCallFuture<'a> {
        let started = Instant::now();
        let holder_scope = self.settings.holder_scope();
        let operation_kind = params.plan_params.operation_kind();
        let run_key_scope = payload.idempotency_key.scope_kind().name();
        let run_key_issued_at_unix_millis = payload.idempotency_key.issued_at_unix_millis();

        let span = tracing::info_span!(
            "os_filesystem_invoke",
            run_key_scope = run_key_scope,
            run_key_issued_at_unix_millis = run_key_issued_at_unix_millis,
            holder_scope = holder_scope.name(),
            operation_kind = operation_kind.name(),
            member_identifier = OS_FILESYSTEM_ADAPTER_MEMBER_IDENTIFIER.name(),
        );

        let intake_res = {
            let _entered = span.enter();
            validate_invoke_intake(
                &self.settings,
                &self.declaration,
                params.plan_params,
                payload,
            )
        };

        let validated = match intake_res {
            Ok(v) => v,
            Err(err) => {
                {
                    let _entered = span.enter();
                    emit_err_outcome_event(&err, elapsed_micros_u64(started));
                }
                return Box::pin(InstrumentedFuture {
                    span,
                    inner: Box::pin(std::future::ready(Err(*err))),
                });
            }
        };

        let root_path = self.settings.root_directory().to_path_buf();
        let lock = Arc::clone(&self.coordination_lock);

        let inner: FilesystemPortCallFuture<'a> = Box::pin(async move {
            let gate = MutationGate::new();
            let mut cancel_guard = CancellationDropGuard::new(gate.clone());
            let gate_for_task = gate.clone();

            let target_path_for_task = validated.target_path.clone();
            let permission_for_task = validated.principal_permission;
            let deadline_millis = validated.effective_deadline_millis;
            let blocking_plan = validated.blocking_plan;

            let join_handle = tokio::task::spawn_blocking(move || {
                let _lock_guard = lock
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                match blocking_plan {
                    BlockingOperationPlan::EnsureDirectory {
                        includes_staging_dir,
                    } => execute_ensure_scoped_directory(EnsureDirBlockingParams {
                        root: &root_path,
                        target_path: &target_path_for_task,
                        includes_staging_dir,
                        gate: &gate_for_task,
                        deadline_millis,
                    }),
                    BlockingOperationPlan::ReadEntry {
                        missing_entry_policy,
                        optional_expected_secret_form,
                        expected_merkle_root_form,
                        expected_merkle_root,
                        plan_max_io_bytes,
                        settings_max_io_bytes,
                    } => execute_read_committed_entry(ReadEntryBlockingParams {
                        root: &root_path,
                        target_path: &target_path_for_task,
                        principal_permission: permission_for_task,
                        missing_entry_policy,
                        optional_expected_secret_form,
                        expected_merkle_root_form,
                        expected_merkle_root,
                        plan_max_io_bytes,
                        settings_max_io_bytes,
                    }),
                    BlockingOperationPlan::FreshAtomicWrite {
                        staging_key,
                        write_form,
                        payload_bytes,
                        optional_merkle_root,
                    } => execute_fresh_atomic_write(FreshAtomicWriteBlockingParams {
                        root: &root_path,
                        target_path: &target_path_for_task,
                        principal_permission: permission_for_task,
                        staging_key,
                        write_form,
                        payload_bytes,
                        optional_merkle_root,
                        gate: &gate_for_task,
                        deadline_millis,
                    }),
                    BlockingOperationPlan::ResumeAtomicWrite {
                        prior_staging_key,
                        write_form,
                        replacement_policy,
                        settled_output_custody,
                        optional_expected_byte_length,
                        optional_merkle_root,
                        plan_max_io_bytes,
                        settings_max_io_bytes,
                    } => execute_resume_atomic_write(ResumeAtomicWriteBlockingParams {
                        root: &root_path,
                        target_path: &target_path_for_task,
                        principal_permission: permission_for_task,
                        prior_staging_key,
                        write_form,
                        replacement_policy,
                        settled_output_custody,
                        optional_expected_byte_length,
                        optional_merkle_root,
                        plan_max_io_bytes,
                        settings_max_io_bytes,
                        gate: &gate_for_task,
                        deadline_millis,
                    }),
                    BlockingOperationPlan::FinalizeProvisional {
                        provisional_staging_key,
                    } => execute_finalize_provisional_write(FinalizeProvisionalBlockingParams {
                        root: &root_path,
                        target_path: &target_path_for_task,
                        provisional_staging_key,
                        gate: &gate_for_task,
                        deadline_millis,
                    }),
                    BlockingOperationPlan::CompensateProvisional {
                        provisional_staging_key,
                        rollback_mode,
                        is_resume,
                    } => {
                        execute_compensate_provisional_write(CompensateProvisionalBlockingParams {
                            root: &root_path,
                            target_path: &target_path_for_task,
                            principal_permission: permission_for_task,
                            provisional_staging_key,
                            rollback_mode,
                            is_resume,
                            gate: &gate_for_task,
                            deadline_millis,
                        })
                    }
                    BlockingOperationPlan::RemoveEntry => {
                        execute_remove_scoped_entry(RemoveEntryBlockingParams {
                            root: &root_path,
                            target_path: &target_path_for_task,
                            gate: &gate_for_task,
                            deadline_millis,
                        })
                    }
                }
            });

            let timed =
                tokio::time::timeout(Duration::from_millis(deadline_millis), join_handle).await;
            cancel_guard.disarm();

            let blocking_res = match timed {
                Err(_elapsed) => {
                    emit_setting_event(
                        "plan_params.call_deadline_millis",
                        deadline_millis,
                        deadline_millis,
                    );
                    let detail = OsFilesystemFailureDetail::CallDeadlineExceeded {
                        deadline_millis,
                        phase: OsFilesystemPhase::DeadlineEnforcement,
                    };
                    let err = if gate.try_cancel_before_mutation() {
                        lift_os_pre_custody_error(
                            validated.stage_context,
                            holder_scope,
                            operation_kind,
                            FilesystemPreCustodyDisposition::PreEffectFailure,
                            detail,
                            package_stage_recovered_inputs(
                                validated.optional_single_use_token,
                                validated.optional_custody_secret,
                            ),
                        )
                    } else {
                        drop(validated.optional_single_use_token);
                        drop(validated.optional_custody_secret);
                        lift_os_post_custody_error(
                            validated.stage_context,
                            holder_scope,
                            operation_kind,
                            FilesystemPostCustodyDisposition::AmbiguousInFlight,
                            detail,
                        )
                    };
                    emit_err_outcome_event(&err, elapsed_micros_u64(started));
                    return Err(*err);
                }
                Ok(Err(_join_err)) => {
                    let detail = OsFilesystemFailureDetail::BlockingTaskJoin {
                        phase: OsFilesystemPhase::PathResolution,
                    };
                    let err = if gate.try_cancel_before_mutation() {
                        lift_os_pre_custody_error(
                            validated.stage_context,
                            holder_scope,
                            operation_kind,
                            FilesystemPreCustodyDisposition::PreEffectFailure,
                            detail,
                            package_stage_recovered_inputs(
                                validated.optional_single_use_token,
                                validated.optional_custody_secret,
                            ),
                        )
                    } else {
                        drop(validated.optional_single_use_token);
                        drop(validated.optional_custody_secret);
                        lift_os_post_custody_error(
                            validated.stage_context,
                            holder_scope,
                            operation_kind,
                            FilesystemPostCustodyDisposition::AmbiguousInFlight,
                            detail,
                        )
                    };
                    emit_err_outcome_event(&err, elapsed_micros_u64(started));
                    return Err(*err);
                }
                Ok(Ok(res)) => res,
            };

            let success = match blocking_res {
                Ok(ok) => ok,
                Err(failure) => {
                    if let Some(ev) = failure.optional_setting_event {
                        emit_setting_event(ev.setting, ev.actual_value, ev.declared_limit);
                    }
                    let err = match failure.disposition {
                        BlockingFailureDisposition::PreCustody(disp) => lift_os_pre_custody_error(
                            validated.stage_context,
                            holder_scope,
                            operation_kind,
                            disp,
                            failure.detail,
                            package_stage_recovered_inputs(
                                validated.optional_single_use_token,
                                validated.optional_custody_secret,
                            ),
                        ),
                        BlockingFailureDisposition::PostCustody(disp) => {
                            drop(validated.optional_single_use_token);
                            drop(validated.optional_custody_secret);
                            lift_os_post_custody_error(
                                validated.stage_context,
                                holder_scope,
                                operation_kind,
                                disp,
                                failure.detail,
                            )
                        }
                    };
                    emit_err_outcome_event(&err, elapsed_micros_u64(started));
                    return Err(*err);
                }
            };

            let commit_mode = match operation_kind {
                FilesystemOperationKind::ReadCommittedEntry => SingleUseCommitMode::OutputEmission,
                FilesystemOperationKind::EnsureScopedDirectory
                | FilesystemOperationKind::AtomicTempThenRenameWrite
                | FilesystemOperationKind::FinalizeProvisionalWrite
                | FilesystemOperationKind::CompensateProvisionalWrite
                | FilesystemOperationKind::RemoveScopedEntry => {
                    SingleUseCommitMode::DurableStoreCustody
                }
            };
            let optional_commit_receipt = match commit_optional_single_use_token(
                validated.optional_single_use_token,
                commit_mode,
            ) {
                Ok(receipt) => receipt,
                Err(detail) => {
                    let err = lift_os_pre_custody_error(
                        validated.stage_context,
                        holder_scope,
                        operation_kind,
                        FilesystemPreCustodyDisposition::ValueRefusal,
                        detail,
                        None,
                    );
                    emit_err_outcome_event(&err, elapsed_micros_u64(started));
                    return Err(*err);
                }
            };
            drop(validated.optional_custody_secret);

            let detail_res = build_operation_output(
                success,
                validated.is_fresh,
                optional_commit_receipt,
                validated.single_use_input_form,
            );

            let op_output = match detail_res {
                Ok(out) => out,
                Err(detail) => {
                    let err = lift_os_pre_custody_error(
                        validated.stage_context,
                        holder_scope,
                        operation_kind,
                        FilesystemPreCustodyDisposition::ValueRefusal,
                        detail,
                        None,
                    );
                    emit_err_outcome_event(&err, elapsed_micros_u64(started));
                    return Err(*err);
                }
            };

            let output = match FilesystemOutput::try_new(FilesystemOutputParams {
                output_form: validated.expected_output_form,
                target_path: validated.target_path,
                applied_permission: validated.principal_permission,
                detail: op_output,
            }) {
                Ok(out) => out,
                Err(port_err) => {
                    let err = lift_os_pre_custody_error(
                        validated.stage_context,
                        holder_scope,
                        operation_kind,
                        FilesystemPreCustodyDisposition::ValueRefusal,
                        OsFilesystemFailureDetail::Port(port_err),
                        None,
                    );
                    emit_err_outcome_event(&err, elapsed_micros_u64(started));
                    return Err(*err);
                }
            };

            emit_ok_outcome_event(
                operation_kind,
                output.applied_permission(),
                elapsed_micros_u64(started),
            );
            Ok(output)
        });

        Box::pin(InstrumentedFuture { span, inner })
    }
}
