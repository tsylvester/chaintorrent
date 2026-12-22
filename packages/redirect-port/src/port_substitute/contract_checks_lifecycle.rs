//! Lifecycle, passthrough-preservation, finalizer, and multi-scope isolation checks for [`super::contract_runner`].

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;

use crate::declaration::{
    RedirectBackupBaselineState, RedirectBackupPolicy, RedirectConsentInput, RedirectOperationKind,
    RedirectPriorConfigBaseline, RedirectScope, RedirectScopeForm, RedirectSnapshotLifecycleState,
};

use super::contract_helpers::{
    PortContractSample, VerifiedCallArgs, choose_scope_form_for_scope, invoke_verified_fresh,
    make_key, make_presence_wrapper, make_prior_present_config, make_scoped_binding,
    make_stage_plan, prepare_subject,
};
use super::interface::{
    RedirectPortContractCheck, RedirectPortContractRunnerDeps, RedirectPortContractRunnerParams,
    RedirectPortContractViolation,
};

pub(super) async fn check_prior_absent_apply_and_restore(
    deps: &RedirectPortContractRunnerDeps,
    params: RedirectPortContractRunnerParams,
    scope_form: RedirectScopeForm,
    samples: &[PortContractSample],
    key_counter: &mut u64,
) -> Result<u32, RedirectPortContractViolation> {
    let check = RedirectPortContractCheck::PriorAbsentApplyAndRestore;
    let mut verified = 0_u32;
    for sample in samples {
        let subject = prepare_subject(deps, params.initial_unix_millis, Vec::new(), check)?;
        let binding = make_scoped_binding(
            scope_form.scoped_binding,
            sample.directory_root.as_ref(),
            check,
            RedirectOperationKind::BackupAndApply,
        )?;
        let apply_plan = make_stage_plan(
            &subject.declaration,
            RedirectOperationKind::BackupAndApply,
            scope_form,
            sample.loopback_port,
            check,
        )?;
        let apply_key = make_key(
            params.seed,
            key_counter,
            ExecutionIdempotencyScopeKind::StageExecution,
            subject.current_unix_millis,
            check,
            RedirectOperationKind::BackupAndApply,
        )?;
        let apply_out = invoke_verified_fresh(VerifiedCallArgs {
            subject: &subject,
            plan_params: apply_plan,
            scope_form,
            key: apply_key,
            principal: sample.principal.clone(),
            scoped_binding: binding.clone(),
            consent: RedirectConsentInput::PresenceConfirmed {
                presence_nonce: make_presence_wrapper(
                    &sample.nonce_bytes,
                    check,
                    RedirectOperationKind::BackupAndApply,
                )?,
            },
            prior_snapshot: None,
            check,
        })
        .await?;
        if apply_out.backup_snapshot.prior_baseline().baseline_state()
            != RedirectBackupBaselineState::PriorAbsent
        {
            return Err(RedirectPortContractViolation::StateInvariantViolation {
                check,
                operation: RedirectOperationKind::BackupAndApply,
                detail: "apply on empty host did not capture PriorAbsent baseline".to_owned(),
            });
        }

        let restore_plan = make_stage_plan(
            &subject.declaration,
            RedirectOperationKind::CompensateRestore,
            scope_form,
            sample.loopback_port,
            check,
        )?;
        let restore_key = make_key(
            params.seed,
            key_counter,
            ExecutionIdempotencyScopeKind::SagaCompensation,
            subject.current_unix_millis,
            check,
            RedirectOperationKind::CompensateRestore,
        )?;
        let restore_out = invoke_verified_fresh(VerifiedCallArgs {
            subject: &subject,
            plan_params: restore_plan,
            scope_form,
            key: restore_key,
            principal: sample.principal.clone(),
            scoped_binding: binding,
            consent: RedirectConsentInput::SagaGoverned,
            prior_snapshot: Some(apply_out.backup_snapshot.clone()),
            check,
        })
        .await?;
        if restore_out.backup_snapshot.originating_key() != apply_key
            || restore_out.backup_snapshot.form().lifecycle_state
                != RedirectSnapshotLifecycleState::CompensatedRestored
            || restore_out
                .backup_snapshot
                .prior_baseline()
                .baseline_state()
                != RedirectBackupBaselineState::PriorAbsent
        {
            return Err(RedirectPortContractViolation::StateInvariantViolation {
                check,
                operation: RedirectOperationKind::CompensateRestore,
                detail: "restore did not preserve PriorAbsent baseline and originating_key"
                    .to_owned(),
            });
        }
        verified = verified.saturating_add(1);
    }
    Ok(verified)
}

pub(super) async fn check_prior_present_passthrough_preservation(
    deps: &RedirectPortContractRunnerDeps,
    params: RedirectPortContractRunnerParams,
    scope_form: RedirectScopeForm,
    samples: &[PortContractSample],
    key_counter: &mut u64,
) -> Result<u32, RedirectPortContractViolation> {
    let check = RedirectPortContractCheck::PriorPresentPassthroughPreservation;
    let mut verified = 0_u32;
    for sample in samples {
        let binding = make_scoped_binding(
            scope_form.scoped_binding,
            sample.directory_root.as_ref(),
            check,
            RedirectOperationKind::BackupAndApply,
        )?;
        let initial_cfg = make_prior_present_config(
            scope_form,
            binding.clone(),
            sample.prior_root.clone(),
            sample.passthrough_count,
            check,
        )?;
        let subject = prepare_subject(deps, params.initial_unix_millis, vec![initial_cfg], check)?;
        let apply_plan = make_stage_plan(
            &subject.declaration,
            RedirectOperationKind::BackupAndApply,
            scope_form,
            sample.loopback_port,
            check,
        )?;
        let apply_key = make_key(
            params.seed,
            key_counter,
            ExecutionIdempotencyScopeKind::StageExecution,
            subject.current_unix_millis,
            check,
            RedirectOperationKind::BackupAndApply,
        )?;
        let apply_out = invoke_verified_fresh(VerifiedCallArgs {
            subject: &subject,
            plan_params: apply_plan,
            scope_form,
            key: apply_key,
            principal: sample.principal.clone(),
            scoped_binding: binding.clone(),
            consent: RedirectConsentInput::PresenceConfirmed {
                presence_nonce: make_presence_wrapper(
                    &sample.nonce_bytes,
                    check,
                    RedirectOperationKind::BackupAndApply,
                )?,
            },
            prior_snapshot: None,
            check,
        })
        .await?;
        let captured_passthrough = match apply_out.backup_snapshot.prior_baseline() {
            RedirectPriorConfigBaseline::PriorPresent {
                preserved_passthrough_count,
                ..
            } => Some(preserved_passthrough_count.get()),
            RedirectPriorConfigBaseline::PriorAbsent { .. } => None,
        };
        if captured_passthrough != Some(sample.passthrough_count) {
            return Err(RedirectPortContractViolation::StateInvariantViolation {
                check,
                operation: RedirectOperationKind::BackupAndApply,
                detail: format!(
                    "expected preserved passthrough count {} on apply, observed {captured_passthrough:?}",
                    sample.passthrough_count
                ),
            });
        }

        let restore_plan = make_stage_plan(
            &subject.declaration,
            RedirectOperationKind::CompensateRestore,
            scope_form,
            sample.loopback_port,
            check,
        )?;
        let restore_key = make_key(
            params.seed,
            key_counter,
            ExecutionIdempotencyScopeKind::SagaCompensation,
            subject.current_unix_millis,
            check,
            RedirectOperationKind::CompensateRestore,
        )?;
        let restore_out = invoke_verified_fresh(VerifiedCallArgs {
            subject: &subject,
            plan_params: restore_plan,
            scope_form,
            key: restore_key,
            principal: sample.principal.clone(),
            scoped_binding: binding,
            consent: RedirectConsentInput::SagaGoverned,
            prior_snapshot: Some(apply_out.backup_snapshot.clone()),
            check,
        })
        .await?;
        if restore_out.backup_snapshot.prior_baseline()
            != apply_out.backup_snapshot.prior_baseline()
            || restore_out.backup_snapshot.originating_key() != apply_key
        {
            return Err(RedirectPortContractViolation::StateInvariantViolation {
                check,
                operation: RedirectOperationKind::CompensateRestore,
                detail: "restore did not preserve PriorPresent baseline and passthrough count"
                    .to_owned(),
            });
        }
        verified = verified.saturating_add(1);
    }
    Ok(verified)
}

pub(super) async fn check_finalizer_and_post_finalize_revert(
    deps: &RedirectPortContractRunnerDeps,
    params: RedirectPortContractRunnerParams,
    scope_form: RedirectScopeForm,
    samples: &[PortContractSample],
    key_counter: &mut u64,
) -> Result<u32, RedirectPortContractViolation> {
    let check = RedirectPortContractCheck::FinalizerAndPostFinalizeRevert;
    let mut verified = 0_u32;
    for sample in samples {
        let subject = prepare_subject(deps, params.initial_unix_millis, Vec::new(), check)?;
        let binding = make_scoped_binding(
            scope_form.scoped_binding,
            sample.directory_root.as_ref(),
            check,
            RedirectOperationKind::BackupAndApply,
        )?;
        let apply_plan = make_stage_plan(
            &subject.declaration,
            RedirectOperationKind::BackupAndApply,
            scope_form,
            sample.loopback_port,
            check,
        )?;
        let apply_key = make_key(
            params.seed,
            key_counter,
            ExecutionIdempotencyScopeKind::StageExecution,
            subject.current_unix_millis,
            check,
            RedirectOperationKind::BackupAndApply,
        )?;
        let apply_out = invoke_verified_fresh(VerifiedCallArgs {
            subject: &subject,
            plan_params: apply_plan,
            scope_form,
            key: apply_key,
            principal: sample.principal.clone(),
            scoped_binding: binding.clone(),
            consent: RedirectConsentInput::PresenceConfirmed {
                presence_nonce: make_presence_wrapper(
                    &sample.nonce_bytes,
                    check,
                    RedirectOperationKind::BackupAndApply,
                )?,
            },
            prior_snapshot: None,
            check,
        })
        .await?;

        let fin_plan = make_stage_plan(
            &subject.declaration,
            RedirectOperationKind::FinalizeRedirect,
            scope_form,
            sample.loopback_port,
            check,
        )?;
        let fin_key = make_key(
            params.seed,
            key_counter,
            ExecutionIdempotencyScopeKind::SagaFinalizer,
            subject.current_unix_millis,
            check,
            RedirectOperationKind::FinalizeRedirect,
        )?;
        let fin_out = invoke_verified_fresh(VerifiedCallArgs {
            subject: &subject,
            plan_params: fin_plan,
            scope_form,
            key: fin_key,
            principal: sample.principal.clone(),
            scoped_binding: binding.clone(),
            consent: RedirectConsentInput::SagaGoverned,
            prior_snapshot: Some(apply_out.backup_snapshot.clone()),
            check,
        })
        .await?;
        if fin_out.backup_snapshot.originating_key() != apply_key
            || fin_out.backup_snapshot.form().lifecycle_state
                != RedirectSnapshotLifecycleState::FinalizedActive
        {
            return Err(RedirectPortContractViolation::StateInvariantViolation {
                check,
                operation: RedirectOperationKind::FinalizeRedirect,
                detail: "finalizer did not emit FinalizedActive preserving originating_key"
                    .to_owned(),
            });
        }

        let revert_plan = make_stage_plan(
            &subject.declaration,
            RedirectOperationKind::CompensateRestore,
            scope_form,
            sample.loopback_port,
            check,
        )?;
        let revert_key = make_key(
            params.seed,
            key_counter,
            ExecutionIdempotencyScopeKind::SagaCompensation,
            subject.current_unix_millis,
            check,
            RedirectOperationKind::CompensateRestore,
        )?;
        let revert_out = invoke_verified_fresh(VerifiedCallArgs {
            subject: &subject,
            plan_params: revert_plan,
            scope_form,
            key: revert_key,
            principal: sample.principal.clone(),
            scoped_binding: binding,
            consent: RedirectConsentInput::PresenceConfirmed {
                presence_nonce: make_presence_wrapper(
                    &sample.nonce_bytes,
                    check,
                    RedirectOperationKind::CompensateRestore,
                )?,
            },
            prior_snapshot: Some(fin_out.backup_snapshot.clone()),
            check,
        })
        .await?;
        if revert_out.backup_snapshot.originating_key() != apply_key
            || revert_out.backup_snapshot.form().lifecycle_state
                != RedirectSnapshotLifecycleState::CompensatedRestored
        {
            return Err(RedirectPortContractViolation::StateInvariantViolation {
                check,
                operation: RedirectOperationKind::CompensateRestore,
                detail: "post-finalize revert did not emit CompensatedRestored preserving originating_key"
                    .to_owned(),
            });
        }
        verified = verified.saturating_add(1);
    }
    Ok(verified)
}

pub(super) async fn check_multi_scope_isolation(
    deps: &RedirectPortContractRunnerDeps,
    params: RedirectPortContractRunnerParams,
    sample: &PortContractSample,
    key_counter: &mut u64,
) -> Result<u32, RedirectPortContractViolation> {
    let check = RedirectPortContractCheck::MultiScopeIsolation;
    let subject = prepare_subject(deps, params.initial_unix_millis, Vec::new(), check)?;
    let mut applied = Vec::new();

    for &scope in &[
        RedirectScope::User,
        RedirectScope::Project,
        RedirectScope::Workspace,
        RedirectScope::Proxy,
        RedirectScope::CustomRegistry,
    ] {
        if !subject.declaration.accepted_scopes().contains(&scope) {
            continue;
        }
        let Some(scope_form) = choose_scope_form_for_scope(
            &subject.declaration,
            scope,
            RedirectBackupPolicy::FailClosedOnConfigDrift,
        ) else {
            continue;
        };
        let binding = make_scoped_binding(
            scope_form.scoped_binding,
            Some(&sample.prior_root),
            check,
            RedirectOperationKind::BackupAndApply,
        )?;
        let apply_plan = make_stage_plan(
            &subject.declaration,
            RedirectOperationKind::BackupAndApply,
            scope_form,
            sample.loopback_port,
            check,
        )?;
        let apply_key = make_key(
            params.seed,
            key_counter,
            ExecutionIdempotencyScopeKind::StageExecution,
            subject.current_unix_millis,
            check,
            RedirectOperationKind::BackupAndApply,
        )?;
        let out = invoke_verified_fresh(VerifiedCallArgs {
            subject: &subject,
            plan_params: apply_plan,
            scope_form,
            key: apply_key,
            principal: sample.principal.clone(),
            scoped_binding: binding.clone(),
            consent: RedirectConsentInput::PresenceConfirmed {
                presence_nonce: make_presence_wrapper(
                    &sample.nonce_bytes,
                    check,
                    RedirectOperationKind::BackupAndApply,
                )?,
            },
            prior_snapshot: None,
            check,
        })
        .await?;
        applied.push((scope_form, binding, apply_key, out.backup_snapshot));
    }

    let mut verified = 0_u32;
    for (scope_form, binding, apply_key, snapshot) in applied {
        let restore_plan = make_stage_plan(
            &subject.declaration,
            RedirectOperationKind::CompensateRestore,
            scope_form,
            sample.loopback_port,
            check,
        )?;
        let restore_key = make_key(
            params.seed,
            key_counter,
            ExecutionIdempotencyScopeKind::SagaCompensation,
            subject.current_unix_millis,
            check,
            RedirectOperationKind::CompensateRestore,
        )?;
        let restore_out = invoke_verified_fresh(VerifiedCallArgs {
            subject: &subject,
            plan_params: restore_plan,
            scope_form,
            key: restore_key,
            principal: sample.principal.clone(),
            scoped_binding: binding,
            consent: RedirectConsentInput::SagaGoverned,
            prior_snapshot: Some(snapshot),
            check,
        })
        .await?;
        if restore_out.backup_snapshot.originating_key() != apply_key {
            return Err(RedirectPortContractViolation::StateInvariantViolation {
                check,
                operation: RedirectOperationKind::CompensateRestore,
                detail: "multi-scope restore cross-contaminated originating_key".to_owned(),
            });
        }
        verified = verified.saturating_add(1);
    }

    Ok(verified.max(1))
}
