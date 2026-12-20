//! [`IFilesystemPort::invoke`] entrypoint orchestrating direct `tracing` span instrumentation, outer-edge states, intake validation, and virtual-tree operation dispatch for [`super::FilesystemPortSubstitute`].

use crate::acceptance::{
    AcceptFilesystemStageDeps, AcceptFilesystemStageParams, accept_filesystem_stage,
};
use crate::declaration::{FilesystemInputSlot, FilesystemOperationKind};
use crate::error::{FilesystemPostCustodyDisposition, FilesystemPreCustodyDisposition};
use crate::port::{
    FilesystemInvocationEnvelope, FilesystemPortCallFuture, FilesystemPortCallParams,
    FilesystemPortCallPayload, FilesystemResumeOperationDirective, IFilesystemPort,
};

use super::interface::{
    FilesystemPortSubstitute, FilesystemSubstituteState, SubstituteFilesystemMemberError,
};
use super::interface_substitute::{InternalInvokeReturn, ScopeVirtualTree};
use super::invoke_dir_and_read::{execute_ensure_scoped_directory, execute_read_committed_entry};
use super::invoke_ops::{
    execute_compensate_provisional, execute_finalize_provisional, execute_remove_scoped_entry,
};
use super::invoke_validation::{
    apply_post_commit_state, emit_refusal_setting_events, make_post_custody_member_err,
    make_pre_custody_member_err, make_slot_refusal_err, project_acceptance_payload,
    touches_staging_info, validate_receipts_and_bounds,
};
use super::invoke_write_and_resume::execute_resume_atomic_write;
use super::invoke_write_fresh::execute_fresh_atomic_write;
use super::virtual_tree::{
    build_stage_error_context_infallible, check_anomalies_and_ancestors, emit_setting_event,
};

impl IFilesystemPort for FilesystemPortSubstitute {
    fn invoke<'a>(
        &'a self,
        params: FilesystemPortCallParams,
        payload: FilesystemPortCallPayload,
    ) -> FilesystemPortCallFuture<'a> {
        let result = self.invoke_sync(params, payload).map_err(|err| *err);
        Box::pin(std::future::ready(result))
    }
}

impl FilesystemPortSubstitute {
    fn invoke_sync(
        &self,
        params: FilesystemPortCallParams,
        payload: FilesystemPortCallPayload,
    ) -> InternalInvokeReturn {
        let holder_scope = self.declaration.holder_scope();
        let operation_kind = params.plan_params.operation_kind();
        let run_key_scope = payload.idempotency_key.scope_kind().name();
        let run_key_issued_at_unix_millis = payload.idempotency_key.issued_at_unix_millis();

        let mut guard = self
            .shared_host
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let active_state = guard.active_state;

        let span = tracing::info_span!(
            "filesystem_substitute_invoke",
            run_key_scope = run_key_scope,
            run_key_issued_at_unix_millis = run_key_issued_at_unix_millis,
            holder_scope = holder_scope.name(),
            operation_kind = operation_kind.name(),
            member_identifier = self.declaration.identifier().name(),
            substitute_state = active_state.name(),
        );
        let _entered = span.enter();

        let stage_context = build_stage_error_context_infallible(
            holder_scope,
            operation_kind,
            Some(self.declaration.identifier()),
            Some(payload.envelope.target_path()),
            Some(payload.idempotency_key),
            payload.optional_fencing_token,
        );

        // 1. Outer-edge pre-effect states
        match active_state {
            FilesystemSubstituteState::PreEffectIoUnavailable => {
                drop(guard);
                return Err(make_pre_custody_member_err(
                    stage_context,
                    FilesystemPreCustodyDisposition::PreEffectFailure,
                    Box::new(SubstituteFilesystemMemberError::StorageVolumeUnavailable {
                        operation_kind,
                    }),
                    payload.into_recovered_inputs(),
                ));
            }
            FilesystemSubstituteState::CrashAfterStagingBeforeRename
            | FilesystemSubstituteState::CrashAfterPartialStagingWrite
                if operation_kind == FilesystemOperationKind::ReadCommittedEntry =>
            {
                drop(guard);
                return Err(make_pre_custody_member_err(
                    stage_context,
                    FilesystemPreCustodyDisposition::PreEffectFailure,
                    Box::new(SubstituteFilesystemMemberError::StorageVolumeUnavailable {
                        operation_kind,
                    }),
                    payload.into_recovered_inputs(),
                ));
            }
            FilesystemSubstituteState::PreEffectPrincipalAccessDenied => {
                drop(guard);
                return Err(make_pre_custody_member_err(
                    stage_context,
                    FilesystemPreCustodyDisposition::ValueRefusal,
                    Box::new(SubstituteFilesystemMemberError::PrincipalPermissionDenied {
                        holder_scope,
                        operation_kind,
                    }),
                    payload.into_recovered_inputs(),
                ));
            }
            FilesystemSubstituteState::DeadlineElapsedBeforeEffect => {
                let deadline_millis = params.plan_params.call_deadline_millis();
                emit_setting_event(
                    "plan_params.call_deadline_millis",
                    deadline_millis,
                    deadline_millis,
                );
                drop(guard);
                return Err(make_pre_custody_member_err(
                    stage_context,
                    FilesystemPreCustodyDisposition::PreEffectFailure,
                    Box::new(
                        SubstituteFilesystemMemberError::CallDeadlineElapsedBeforeEffect {
                            operation_kind,
                            deadline_millis,
                        },
                    ),
                    payload.into_recovered_inputs(),
                ));
            }
            FilesystemSubstituteState::Healthy
            | FilesystemSubstituteState::CrashAfterStagingBeforeRename
            | FilesystemSubstituteState::CrashAfterPartialStagingWrite
            | FilesystemSubstituteState::AmbiguousCrashAfterRenameBeforeConfirmation
            | FilesystemSubstituteState::SettledPostCommitSyncFailure => {}
        }

        // 2. Execution context & acceptance checks
        if !params.plan_params.effect_declaration().is_irreversible()
            && matches!(
                payload.envelope,
                FilesystemInvocationEnvelope::ResumeByKey(_)
            )
        {
            drop(guard);
            return Err(make_pre_custody_member_err(
                stage_context,
                FilesystemPreCustodyDisposition::ValueRefusal,
                Box::new(
                    SubstituteFilesystemMemberError::ReadOnlyStageDisallowsKeyResume {
                        operation_kind,
                    },
                ),
                payload.into_recovered_inputs(),
            ));
        }

        let staging_key_opt = match payload.validate_execution_context(operation_kind) {
            Ok(opt_key) => opt_key,
            Err(port_err) => {
                drop(guard);
                return Err(make_pre_custody_member_err(
                    stage_context,
                    FilesystemPreCustodyDisposition::ValueRefusal,
                    Box::new(port_err),
                    payload.into_recovered_inputs(),
                ));
            }
        };

        if let FilesystemInvocationEnvelope::ResumeByKey(resume) = &payload.envelope
            && let FilesystemResumeOperationDirective::AtomicWrite {
                replacement_policy,
                settled_output_custody,
                ..
            } = resume.directive()
        {
            let write_matches = params
                .plan_params
                .expected_input_forms()
                .atomic_write_form()
                .is_some_and(|wf| {
                    wf.replacement_policy() == *replacement_policy
                        && wf.settled_output_custody() == *settled_output_custody
                });
            if !write_matches {
                drop(guard);
                return Err(make_slot_refusal_err(
                    stage_context,
                    FilesystemInputSlot::AtomicWritePayload,
                    payload.into_recovered_inputs(),
                ));
            }
        }

        if let FilesystemInvocationEnvelope::Fresh(fresh) = &payload.envelope
            && let Some(wp) = fresh.optional_write_payload()
            && !wp.matches_persistence_form()
        {
            drop(guard);
            return Err(make_slot_refusal_err(
                stage_context,
                FilesystemInputSlot::AtomicWritePayload,
                payload.into_recovered_inputs(),
            ));
        }

        let accept_payload = project_acceptance_payload(&params.plan_params, &payload);
        let expected_output_form = match accept_filesystem_stage(
            &AcceptFilesystemStageDeps,
            AcceptFilesystemStageParams {
                declaration: &self.declaration,
                plan_params: params.plan_params,
            },
            accept_payload,
        ) {
            Ok(form) => form,
            Err(refusal) => {
                emit_refusal_setting_events(&refusal);
                drop(guard);
                return match refusal.offending_slot() {
                    Some(expected_slot) => Err(make_slot_refusal_err(
                        stage_context,
                        expected_slot,
                        payload.into_recovered_inputs(),
                    )),
                    None => Err(make_pre_custody_member_err(
                        stage_context,
                        FilesystemPreCustodyDisposition::ValueRefusal,
                        Box::new(refusal),
                        payload.into_recovered_inputs(),
                    )),
                };
            }
        };

        // 3. Receipt decoding, byte-ceiling, and cross-slot value checks
        if let Some(source) = validate_receipts_and_bounds(&params.plan_params, &payload) {
            drop(guard);
            return Err(make_pre_custody_member_err(
                stage_context,
                FilesystemPreCustodyDisposition::ValueRefusal,
                source,
                payload.into_recovered_inputs(),
            ));
        }

        // 4. Anomaly and ancestor-kind checks
        let staging_touch = touches_staging_info(&payload);
        let tree = guard
            .scopes
            .entry(holder_scope)
            .or_insert_with(ScopeVirtualTree::empty);
        if let Some(anomaly_err) = check_anomalies_and_ancestors(
            tree,
            holder_scope,
            payload.envelope.target_path(),
            staging_touch.touches_staging_dir,
            staging_touch.optional_artifact_name.as_deref(),
        ) {
            drop(guard);
            return Err(make_pre_custody_member_err(
                stage_context,
                FilesystemPreCustodyDisposition::ValueRefusal,
                Box::new(anomaly_err),
                payload.into_recovered_inputs(),
            ));
        }

        // 5. Crash-during-staging interception on non-Fresh-AtomicWrite mutating operations
        let is_fresh_atomic_write = operation_kind
            == FilesystemOperationKind::AtomicTempThenRenameWrite
            && matches!(payload.envelope, FilesystemInvocationEnvelope::Fresh(_));
        if matches!(
            active_state,
            FilesystemSubstituteState::CrashAfterStagingBeforeRename
                | FilesystemSubstituteState::CrashAfterPartialStagingWrite
        ) && !is_fresh_atomic_write
        {
            drop(guard);
            return Err(make_post_custody_member_err(
                stage_context,
                FilesystemPostCustodyDisposition::AmbiguousInFlight,
                Box::new(
                    SubstituteFilesystemMemberError::UnconfirmedMutationAfterCommit {
                        operation_kind,
                    },
                ),
            ));
        }

        // 6. Execute operation on virtual tree while mutex is held
        let op_result = match operation_kind {
            FilesystemOperationKind::EnsureScopedDirectory => execute_ensure_scoped_directory(
                tree,
                expected_output_form,
                stage_context.clone(),
                payload,
            ),
            FilesystemOperationKind::ReadCommittedEntry => execute_read_committed_entry(
                tree,
                &self.integrity_key,
                &params.plan_params,
                expected_output_form,
                stage_context.clone(),
                payload,
            ),
            FilesystemOperationKind::AtomicTempThenRenameWrite => match payload.envelope {
                FilesystemInvocationEnvelope::Fresh(fresh) => execute_fresh_atomic_write(
                    tree,
                    &self.integrity_key,
                    active_state,
                    expected_output_form,
                    staging_key_opt,
                    stage_context.clone(),
                    fresh,
                ),
                FilesystemInvocationEnvelope::ResumeByKey(resume) => execute_resume_atomic_write(
                    tree,
                    &self.integrity_key,
                    &params.plan_params,
                    expected_output_form,
                    stage_context.clone(),
                    resume,
                ),
            },
            FilesystemOperationKind::FinalizeProvisionalWrite => execute_finalize_provisional(
                tree,
                expected_output_form,
                stage_context.clone(),
                payload,
            ),
            FilesystemOperationKind::CompensateProvisionalWrite => execute_compensate_provisional(
                tree,
                &self.integrity_key,
                expected_output_form,
                stage_context.clone(),
                payload,
            ),
            FilesystemOperationKind::RemoveScopedEntry => execute_remove_scoped_entry(
                tree,
                holder_scope,
                expected_output_form,
                stage_context.clone(),
                payload,
            ),
        };
        drop(guard);

        match op_result {
            Ok(output) => {
                apply_post_commit_state(active_state, operation_kind, stage_context, output)
            }
            Err(err) => Err(err),
        }
    }
}
