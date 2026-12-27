//! Host `.npmrc` transition execution (`BackupAndApply`, `CompensateRestore`, `FinalizeRedirect`) and live drift comparison for [`super`].

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey, FencingToken,
};
use boundary_wrappers::secret_wrapper::SecretWrapper;
use filesystem_port::port::CompensableRollbackMode;
use protocol_products::deployment_identity::PrincipalId;
use protocol_products::merkle_commitment::MerkleRoot;
use redirect_port::declaration::{
    RedirectBackupBaselineState, RedirectBackupPolicy, RedirectBackupSnapshot,
    RedirectBackupSnapshotConstructorParams, RedirectBackupSnapshotForm, RedirectLoopbackPort,
    RedirectOperationKind, RedirectOutput, RedirectOutputSlotForms, RedirectPresentRootForm,
    RedirectPriorConfigBaseline, RedirectScope, RedirectScopeForm, RedirectScopedBinding,
    RedirectSnapshotLifecycleState,
};
use redirect_port::error::{
    RedirectError, RedirectPostCustodyDisposition, RedirectPreEffectDisposition,
};
use redirect_port::reconcile::ValidatedRedirectBindingParts;

use crate::error::{
    NpmRedirectError, NpmRedirectLocalDetail, NpmRedirectLocalPostCustodyParams,
    NpmRedirectLocalPreEffectParams,
};

use super::fs_ops::{
    FsCallContext, fs_atomic_write_npmrc, fs_compensate_provisional, fs_finalize_provisional,
    fs_read_npmrc, fs_remove_npmrc,
};
use super::interface::{
    InternalInvokeReturn, NpmRedirectAdapter, ProvisionalBackupRecord, ZeroizingBytes, lock_journal,
};
use super::npmrc::{
    compute_npmrc_config_root, encode_absent_root_product, parse_npmrc, rewrite_npmrc,
};

/// Inputs for executing a host `.npmrc` transition (`BackupAndApply`, `CompensateRestore`, or `FinalizeRedirect`).
pub(super) struct HostTransitionArgs {
    pub(super) operation: RedirectOperationKind,
    pub(super) execution_scope: ExecutionIdempotencyScopeKind,
    pub(super) idempotency_key: ExecutionStageIdempotencyKey,
    pub(super) fencing_token: FencingToken,
    pub(super) expected_output_forms: RedirectOutputSlotForms,
    pub(super) authorizing_principal: PrincipalId,
    pub(super) scoped_binding: RedirectScopedBinding,
    pub(super) target_binding: ValidatedRedirectBindingParts,
    pub(super) loopback_port: RedirectLoopbackPort,
    pub(super) prior_snapshot: Option<RedirectBackupSnapshot>,
    pub(super) deadline_millis: u64,
    pub(super) drift_as_value_refusal: bool,
}

/// Checks whether live `.npmrc` bytes drifted from `expected_root`.
pub(super) fn is_live_npmrc_drifted(
    live_bytes: Option<&ZeroizingBytes>,
    expected_root: MerkleRoot,
    digest_key: &SecretWrapper,
    root_form: RedirectPresentRootForm,
) -> bool {
    let Some(bytes) = live_bytes else {
        return true;
    };
    match compute_npmrc_config_root(bytes.as_slice(), digest_key, root_form) {
        Ok((live_root, _)) => live_root != expected_root,
        Err(_) => true,
    }
}

/// Executes the host `.npmrc` filesystem transition (`BackupAndApply`, `CompensateRestore`, or `FinalizeRedirect`) via `call_filesystem`.
pub(super) async fn execute_host_operation(
    adapter: &NpmRedirectAdapter,
    args: HostTransitionArgs,
) -> InternalInvokeReturn {
    let scope_form: RedirectScopeForm = args.expected_output_forms.active_scope_form;
    let scope = scope_form.scoped_binding.scope();
    let root_form = scope_form.applied_config_root_form;
    let fs_ctx = FsCallContext {
        operation: args.operation,
        scope,
        execution_scope: Some(args.execution_scope),
        binding: args.target_binding,
        idempotency_key: args.idempotency_key,
        deadline_millis: args.deadline_millis,
    };

    match args.operation {
        RedirectOperationKind::BackupAndApply => {
            execute_backup_and_apply(adapter, args, scope_form, scope, root_form, fs_ctx).await
        }
        RedirectOperationKind::CompensateRestore => {
            execute_compensate_restore(adapter, args, scope_form, scope, root_form, fs_ctx).await
        }
        RedirectOperationKind::FinalizeRedirect => {
            execute_finalize_redirect(adapter, args, scope_form, scope, root_form, fs_ctx).await
        }
    }
}

async fn execute_backup_and_apply(
    adapter: &NpmRedirectAdapter,
    args: HostTransitionArgs,
    scope_form: RedirectScopeForm,
    scope: RedirectScope,
    root_form: RedirectPresentRootForm,
    fs_ctx: FsCallContext,
) -> InternalInvokeReturn {
    let prior_bytes = fs_read_npmrc(adapter, fs_ctx, true).await?;
    let (prior_baseline, raw_slice) = match &prior_bytes {
        None => {
            let absent_root = encode_absent_root_product(root_form).map_err(|decl_err| {
                local_post_error(
                    args.operation,
                    scope,
                    args.execution_scope,
                    RedirectPostCustodyDisposition::AmbiguousInFlightFailure,
                    NpmRedirectLocalDetail::RedirectDeclaration(decl_err),
                )
            })?;
            (
                RedirectPriorConfigBaseline::PriorAbsent { absent_root },
                &[][..],
            )
        }
        Some(bytes) => {
            let parsed = parse_npmrc(bytes.as_slice(), &adapter.settings).map_err(|d| {
                local_post_error(
                    args.operation,
                    scope,
                    args.execution_scope,
                    RedirectPostCustodyDisposition::SettledPostEffectFailure,
                    d,
                )
            })?;
            let (_, prior_root) =
                compute_npmrc_config_root(bytes.as_slice(), &adapter.digest_key, root_form)
                    .map_err(|decl_err| {
                        local_post_error(
                            args.operation,
                            scope,
                            args.execution_scope,
                            RedirectPostCustodyDisposition::AmbiguousInFlightFailure,
                            NpmRedirectLocalDetail::RedirectDeclaration(decl_err),
                        )
                    })?;
            (
                RedirectPriorConfigBaseline::PriorPresent {
                    prior_root,
                    preserved_passthrough_count: parsed.preserved_passthrough_count,
                },
                bytes.as_slice(),
            )
        }
    };

    let rewritten = rewrite_npmrc(
        raw_slice,
        args.loopback_port,
        &adapter.settings,
        &adapter.digest_key,
        root_form,
    )
    .map_err(|d| {
        local_post_error(
            args.operation,
            scope,
            args.execution_scope,
            RedirectPostCustodyDisposition::SettledPostEffectFailure,
            d,
        )
    })?;

    let staging_key =
        fs_atomic_write_npmrc(adapter, fs_ctx, args.fencing_token, &rewritten.bytes).await?;

    {
        let mut guard = lock_journal(&adapter.journal);
        let _ = guard.provisional_backups.insert(
            args.idempotency_key,
            ProvisionalBackupRecord {
                staging_key,
                prior_npmrc_bytes: prior_bytes,
                bak_retired: false,
            },
        );
    }

    let snapshot = RedirectBackupSnapshot::try_new(RedirectBackupSnapshotConstructorParams {
        form: RedirectBackupSnapshotForm {
            member: scope_form.member,
            scoped_binding: scope_form.scoped_binding,
            backup_policy: scope_form.backup_policy,
            principal_form: scope_form.principal_form,
            config_root_form: root_form,
            lifecycle_state: RedirectSnapshotLifecycleState::ProvisionalApplied,
        },
        originating_key: args.idempotency_key,
        authorizing_principal: args.authorizing_principal,
        scoped_binding: args.scoped_binding,
        loopback_port: args.loopback_port,
        prior_baseline,
        applied_config_root: rewritten.applied_root_product,
    })
    .map_err(|decl_err| {
        local_post_error(
            args.operation,
            scope,
            args.execution_scope,
            RedirectPostCustodyDisposition::AmbiguousInFlightFailure,
            NpmRedirectLocalDetail::RedirectDeclaration(decl_err),
        )
    })?;

    Ok(RedirectOutput {
        operation: RedirectOperationKind::BackupAndApply,
        active_scope_form: scope_form,
        backup_snapshot: snapshot,
    })
}

async fn execute_compensate_restore(
    adapter: &NpmRedirectAdapter,
    args: HostTransitionArgs,
    scope_form: RedirectScopeForm,
    scope: RedirectScope,
    root_form: RedirectPresentRootForm,
    fs_ctx: FsCallContext,
) -> InternalInvokeReturn {
    let Some(prior) = args.prior_snapshot else {
        return Err(local_post_error(
            args.operation,
            scope,
            args.execution_scope,
            RedirectPostCustodyDisposition::SettledPostEffectFailure,
            NpmRedirectLocalDetail::BackupSnapshotUnavailable {
                operation: args.operation,
            },
        ));
    };
    let prior_view = prior.verify_receipt(prior.form()).map_err(|decl_err| {
        local_post_error(
            args.operation,
            scope,
            args.execution_scope,
            RedirectPostCustodyDisposition::SettledPostEffectFailure,
            NpmRedirectLocalDetail::RedirectDeclaration(decl_err),
        )
    })?;

    let live_bytes = fs_read_npmrc(adapter, fs_ctx, true).await?;
    if scope_form.backup_policy == RedirectBackupPolicy::FailClosedOnConfigDrift
        && is_live_npmrc_drifted(
            live_bytes.as_ref(),
            prior_view.applied_config_root,
            &adapter.digest_key,
            root_form,
        )
    {
        return Err(drift_error(
            args.operation,
            scope,
            args.execution_scope,
            scope_form.backup_policy,
            args.drift_as_value_refusal,
        ));
    }

    let backup_record = {
        let guard = lock_journal(&adapter.journal);
        guard
            .provisional_backups
            .get(&prior_view.originating_key)
            .cloned()
    };

    let is_provisional =
        prior_view.form.lifecycle_state == RedirectSnapshotLifecycleState::ProvisionalApplied;
    match prior_view.prior_baseline_state {
        RedirectBackupBaselineState::PriorAbsent => {
            if is_provisional
                && let Some(rec) = backup_record
                && !rec.bak_retired
            {
                fs_compensate_provisional(
                    adapter,
                    fs_ctx,
                    args.fencing_token,
                    rec.staging_key,
                    CompensableRollbackMode::RemoveNewlyCreatedTarget,
                )
                .await?;
            } else {
                fs_remove_npmrc(adapter, fs_ctx, args.fencing_token).await?;
            }
        }
        RedirectBackupBaselineState::PriorPresent => {
            if is_provisional
                && let Some(ref rec) = backup_record
                && !rec.bak_retired
            {
                fs_compensate_provisional(
                    adapter,
                    fs_ctx,
                    args.fencing_token,
                    rec.staging_key.clone(),
                    CompensableRollbackMode::RestoreProvisionalBackup,
                )
                .await?;
            } else if let Some(rec) = backup_record
                && let Some(prior_raw) = rec.prior_npmrc_bytes
            {
                let _ =
                    fs_atomic_write_npmrc(adapter, fs_ctx, args.fencing_token, &prior_raw).await?;
            } else {
                return Err(local_post_error(
                    args.operation,
                    scope,
                    args.execution_scope,
                    RedirectPostCustodyDisposition::SettledPostEffectFailure,
                    NpmRedirectLocalDetail::BackupSnapshotUnavailable {
                        operation: args.operation,
                    },
                ));
            }
        }
    }

    let restored_snapshot =
        RedirectBackupSnapshot::try_new(RedirectBackupSnapshotConstructorParams {
            form: RedirectBackupSnapshotForm {
                member: scope_form.member,
                scoped_binding: scope_form.scoped_binding,
                backup_policy: scope_form.backup_policy,
                principal_form: scope_form.principal_form,
                config_root_form: root_form,
                lifecycle_state: RedirectSnapshotLifecycleState::CompensatedRestored,
            },
            originating_key: prior.originating_key(),
            authorizing_principal: args.authorizing_principal,
            scoped_binding: args.scoped_binding,
            loopback_port: args.loopback_port,
            prior_baseline: prior.prior_baseline().clone(),
            applied_config_root: prior.applied_config_root().clone(),
        })
        .map_err(|decl_err| {
            local_post_error(
                args.operation,
                scope,
                args.execution_scope,
                RedirectPostCustodyDisposition::AmbiguousInFlightFailure,
                NpmRedirectLocalDetail::RedirectDeclaration(decl_err),
            )
        })?;

    Ok(RedirectOutput {
        operation: RedirectOperationKind::CompensateRestore,
        active_scope_form: scope_form,
        backup_snapshot: restored_snapshot,
    })
}

async fn execute_finalize_redirect(
    adapter: &NpmRedirectAdapter,
    args: HostTransitionArgs,
    scope_form: RedirectScopeForm,
    scope: RedirectScope,
    root_form: RedirectPresentRootForm,
    fs_ctx: FsCallContext,
) -> InternalInvokeReturn {
    let Some(prior) = args.prior_snapshot else {
        return Err(local_post_error(
            args.operation,
            scope,
            args.execution_scope,
            RedirectPostCustodyDisposition::SettledPostEffectFailure,
            NpmRedirectLocalDetail::BackupSnapshotUnavailable {
                operation: args.operation,
            },
        ));
    };
    let prior_view = prior.verify_receipt(prior.form()).map_err(|decl_err| {
        local_post_error(
            args.operation,
            scope,
            args.execution_scope,
            RedirectPostCustodyDisposition::SettledPostEffectFailure,
            NpmRedirectLocalDetail::RedirectDeclaration(decl_err),
        )
    })?;

    let live_bytes = fs_read_npmrc(adapter, fs_ctx, true).await?;
    if is_live_npmrc_drifted(
        live_bytes.as_ref(),
        prior_view.applied_config_root,
        &adapter.digest_key,
        root_form,
    ) {
        return Err(drift_error(
            args.operation,
            scope,
            args.execution_scope,
            scope_form.backup_policy,
            args.drift_as_value_refusal,
        ));
    }

    let maybe_staging = {
        let guard = lock_journal(&adapter.journal);
        guard
            .provisional_backups
            .get(&prior_view.originating_key)
            .map(|rec| rec.staging_key.clone())
    };
    if let Some(staging_key) = maybe_staging {
        fs_finalize_provisional(adapter, fs_ctx, args.fencing_token, staging_key).await?;
        let mut guard = lock_journal(&adapter.journal);
        if let Some(rec) = guard
            .provisional_backups
            .get_mut(&prior_view.originating_key)
        {
            rec.bak_retired = true;
        }
    }

    let finalized_snapshot =
        RedirectBackupSnapshot::try_new(RedirectBackupSnapshotConstructorParams {
            form: RedirectBackupSnapshotForm {
                member: scope_form.member,
                scoped_binding: scope_form.scoped_binding,
                backup_policy: scope_form.backup_policy,
                principal_form: scope_form.principal_form,
                config_root_form: root_form,
                lifecycle_state: RedirectSnapshotLifecycleState::FinalizedActive,
            },
            originating_key: prior.originating_key(),
            authorizing_principal: args.authorizing_principal,
            scoped_binding: args.scoped_binding,
            loopback_port: args.loopback_port,
            prior_baseline: prior.prior_baseline().clone(),
            applied_config_root: prior.applied_config_root().clone(),
        })
        .map_err(|decl_err| {
            local_post_error(
                args.operation,
                scope,
                args.execution_scope,
                RedirectPostCustodyDisposition::AmbiguousInFlightFailure,
                NpmRedirectLocalDetail::RedirectDeclaration(decl_err),
            )
        })?;

    Ok(RedirectOutput {
        operation: RedirectOperationKind::FinalizeRedirect,
        active_scope_form: scope_form,
        backup_snapshot: finalized_snapshot,
    })
}

fn drift_error(
    operation: RedirectOperationKind,
    scope: RedirectScope,
    execution_scope: ExecutionIdempotencyScopeKind,
    backup_policy: RedirectBackupPolicy,
    as_value_refusal: bool,
) -> Box<RedirectError> {
    let detail = NpmRedirectLocalDetail::ConfigDriftDetected {
        backup_policy,
        operation,
    };
    if as_value_refusal {
        Box::new(
            NpmRedirectError::from_local_pre_effect(NpmRedirectLocalPreEffectParams {
                operation,
                scope: Some(scope),
                execution_scope: Some(execution_scope),
                disposition: RedirectPreEffectDisposition::ValueRefusal,
                detail,
                unconsumed_presence_nonce: None,
            })
            .into_redirect_error(),
        )
    } else {
        local_post_error(
            operation,
            scope,
            execution_scope,
            RedirectPostCustodyDisposition::SettledPostEffectFailure,
            detail,
        )
    }
}

fn local_post_error(
    operation: RedirectOperationKind,
    scope: RedirectScope,
    execution_scope: ExecutionIdempotencyScopeKind,
    disposition: RedirectPostCustodyDisposition,
    detail: NpmRedirectLocalDetail,
) -> Box<RedirectError> {
    Box::new(
        NpmRedirectError::from_local_post_custody(NpmRedirectLocalPostCustodyParams {
            operation,
            scope: Some(scope),
            execution_scope: Some(execution_scope),
            disposition,
            detail,
        })
        .into_redirect_error(),
    )
}
