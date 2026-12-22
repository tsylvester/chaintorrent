//! Drift refusal, force-restore rollback, and idempotent `ResumeByKey` replay checks for [`super::contract_runner`].

use std::collections::BTreeMap;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;

use crate::call::{RedirectCallDeps, RedirectCallParams, call_redirect};
use crate::declaration::{
    RedirectBackupPolicy, RedirectConsentInput, RedirectExecutionPayload, RedirectInput,
    RedirectInvocationEnvelope, RedirectOperationKind, RedirectOutputSlotForms,
    RedirectOutputSlotFormsParams, RedirectScopeForm, RedirectSnapshotLifecycleState,
};
use crate::error::RedirectDisposition;

use super::contract_helpers::{
    PortContractSample, VerifiedCallArgs, invoke_verified_fresh, make_key, make_presence_wrapper,
    make_scoped_binding, make_stage_plan, prepare_subject, retag_snapshot_policy,
};
use super::interface::{
    InjectRedirectHostDriftParams, InjectRedirectHostDriftPayload, RedirectPortContractCheck,
    RedirectPortContractRunnerDeps, RedirectPortContractRunnerParams,
    RedirectPortContractViolation,
};

pub(super) async fn check_fail_closed_drift_refusal(
    deps: &RedirectPortContractRunnerDeps,
    params: RedirectPortContractRunnerParams,
    scope_form: RedirectScopeForm,
    samples: &[PortContractSample],
    key_counter: &mut u64,
) -> Result<u32, RedirectPortContractViolation> {
    let check = RedirectPortContractCheck::FailClosedDriftRefusal;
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

        let _drifted_root = subject
            .driver
            .inject_host_config_drift(
                InjectRedirectHostDriftParams {
                    scope: scope_form.scoped_binding.scope(),
                    scoped_binding_form: scope_form.scoped_binding,
                    drifted_root_form: scope_form.applied_config_root_form,
                    drift_seed: sample.drift_seed,
                },
                InjectRedirectHostDriftPayload {
                    scoped_binding: binding.clone(),
                },
            )
            .map_err(|source| RedirectPortContractViolation::DriverControl { check, source })?;

        let call_deps = RedirectCallDeps {
            members: BTreeMap::from([(
                subject.declaration.identifier(),
                Arc::clone(&subject.port),
            )]),
        };

        // 1. CompensateRestore under FailClosedOnConfigDrift refuses with ValueRefusal + intact SingleUseWrapper recovery.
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
        let nonce_sent = make_presence_wrapper(
            &sample.nonce_bytes,
            check,
            RedirectOperationKind::CompensateRestore,
        )?;
        let nonce_expected = make_presence_wrapper(
            &sample.nonce_bytes,
            check,
            RedirectOperationKind::CompensateRestore,
        )?;
        let restore_res = call_redirect(
            &call_deps,
            RedirectCallParams {
                identifier: subject.declaration.identifier(),
                plan_params: restore_plan,
            },
            RedirectExecutionPayload {
                idempotency_key: restore_key,
                envelope: RedirectInvocationEnvelope::Fresh(Box::new(RedirectInput {
                    scope_form,
                    authorizing_principal: sample.principal.clone(),
                    scoped_binding: binding.clone(),
                    loopback_port: restore_plan.loopback_port,
                    consent: RedirectConsentInput::PresenceConfirmed {
                        presence_nonce: nonce_sent,
                    },
                    prior_snapshot: Some(apply_out.backup_snapshot.clone()),
                })),
            },
        )
        .await;
        match restore_res {
            Ok(_) => {
                return Err(RedirectPortContractViolation::ExpectedRefusalMissing {
                    check,
                    operation: RedirectOperationKind::CompensateRestore,
                    expected_disposition: RedirectDisposition::ValueRefusal,
                });
            }
            Err(err) => {
                if err.disposition() != RedirectDisposition::ValueRefusal {
                    return Err(RedirectPortContractViolation::RefusalDispositionMismatch {
                        check,
                        operation: RedirectOperationKind::CompensateRestore,
                        expected_disposition: RedirectDisposition::ValueRefusal,
                        actual_disposition: err.disposition(),
                        actual_refusal: err.refusal_detail().map(|d| d.kind()),
                    });
                }
                let recovered = err.into_unconsumed_single_use();
                let matches = recovered.as_ref() == Some(&nonce_expected);
                if !matches {
                    return Err(RedirectPortContractViolation::SingleUseRecoveryMismatch {
                        check,
                        operation: RedirectOperationKind::CompensateRestore,
                        expected_recovered: true,
                        actual_recovered: recovered.is_some(),
                    });
                }
            }
        }

        // 2. FinalizeRedirect under FailClosedOnConfigDrift also refuses with ValueRefusal.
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
        let fin_res = call_redirect(
            &call_deps,
            RedirectCallParams {
                identifier: subject.declaration.identifier(),
                plan_params: fin_plan,
            },
            RedirectExecutionPayload {
                idempotency_key: fin_key,
                envelope: RedirectInvocationEnvelope::Fresh(Box::new(RedirectInput {
                    scope_form,
                    authorizing_principal: sample.principal.clone(),
                    scoped_binding: binding,
                    loopback_port: fin_plan.loopback_port,
                    consent: RedirectConsentInput::SagaGoverned,
                    prior_snapshot: Some(apply_out.backup_snapshot),
                })),
            },
        )
        .await;
        match fin_res {
            Ok(_) => {
                return Err(RedirectPortContractViolation::ExpectedRefusalMissing {
                    check,
                    operation: RedirectOperationKind::FinalizeRedirect,
                    expected_disposition: RedirectDisposition::ValueRefusal,
                });
            }
            Err(err) if err.disposition() != RedirectDisposition::ValueRefusal => {
                return Err(RedirectPortContractViolation::RefusalDispositionMismatch {
                    check,
                    operation: RedirectOperationKind::FinalizeRedirect,
                    expected_disposition: RedirectDisposition::ValueRefusal,
                    actual_disposition: err.disposition(),
                    actual_refusal: err.refusal_detail().map(|d| d.kind()),
                });
            }
            Err(_) => {}
        }
        verified = verified.saturating_add(1);
    }
    Ok(verified)
}

pub(super) async fn check_force_restore_over_drift(
    deps: &RedirectPortContractRunnerDeps,
    params: RedirectPortContractRunnerParams,
    scope_form: RedirectScopeForm,
    samples: &[PortContractSample],
    key_counter: &mut u64,
) -> Result<u32, RedirectPortContractViolation> {
    let check = RedirectPortContractCheck::ForceRestoreOverDrift;
    let mut verified = 0_u32;
    for sample in samples {
        let subject = prepare_subject(deps, params.initial_unix_millis, Vec::new(), check)?;
        if !subject
            .declaration
            .accepted_backup_policies()
            .contains(&RedirectBackupPolicy::ForceRestoreFromSnapshotOnDrift)
        {
            return Ok(1);
        }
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

        let _ = subject
            .driver
            .inject_host_config_drift(
                InjectRedirectHostDriftParams {
                    scope: scope_form.scoped_binding.scope(),
                    scoped_binding_form: scope_form.scoped_binding,
                    drifted_root_form: scope_form.applied_config_root_form,
                    drift_seed: sample.drift_seed,
                },
                InjectRedirectHostDriftPayload {
                    scoped_binding: binding.clone(),
                },
            )
            .map_err(|source| RedirectPortContractViolation::DriverControl { check, source })?;

        let force_scope_form = RedirectScopeForm {
            backup_policy: RedirectBackupPolicy::ForceRestoreFromSnapshotOnDrift,
            ..scope_form
        };
        let force_plan = make_stage_plan(
            &subject.declaration,
            RedirectOperationKind::CompensateRestore,
            force_scope_form,
            sample.loopback_port,
            check,
        )?;
        let force_key = make_key(
            params.seed,
            key_counter,
            ExecutionIdempotencyScopeKind::SagaCompensation,
            subject.current_unix_millis,
            check,
            RedirectOperationKind::CompensateRestore,
        )?;
        let force_prior = retag_snapshot_policy(
            &apply_out.backup_snapshot,
            RedirectBackupPolicy::ForceRestoreFromSnapshotOnDrift,
            check,
            RedirectOperationKind::CompensateRestore,
        )?;
        let force_out = invoke_verified_fresh(VerifiedCallArgs {
            subject: &subject,
            plan_params: force_plan,
            scope_form: force_scope_form,
            key: force_key,
            principal: sample.principal.clone(),
            scoped_binding: binding,
            consent: RedirectConsentInput::PresenceConfirmed {
                presence_nonce: make_presence_wrapper(
                    &sample.nonce_bytes,
                    check,
                    RedirectOperationKind::CompensateRestore,
                )?,
            },
            prior_snapshot: Some(force_prior),
            check,
        })
        .await?;
        if force_out.backup_snapshot.form().lifecycle_state
            != RedirectSnapshotLifecycleState::CompensatedRestored
        {
            return Err(RedirectPortContractViolation::StateInvariantViolation {
                check,
                operation: RedirectOperationKind::CompensateRestore,
                detail: "ForceRestoreFromSnapshotOnDrift did not emit CompensatedRestored"
                    .to_owned(),
            });
        }
        verified = verified.saturating_add(1);
    }
    Ok(verified)
}

pub(super) async fn check_idempotent_resume_by_key_replay(
    deps: &RedirectPortContractRunnerDeps,
    params: RedirectPortContractRunnerParams,
    scope_form: RedirectScopeForm,
    samples: &[PortContractSample],
    key_counter: &mut u64,
) -> Result<u32, RedirectPortContractViolation> {
    let check = RedirectPortContractCheck::IdempotentResumeByKeyReplay;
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
        let first = invoke_verified_fresh(VerifiedCallArgs {
            subject: &subject,
            plan_params: apply_plan,
            scope_form,
            key: apply_key,
            principal: sample.principal.clone(),
            scoped_binding: binding,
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

        let call_deps = RedirectCallDeps {
            members: BTreeMap::from([(
                subject.declaration.identifier(),
                Arc::clone(&subject.port),
            )]),
        };
        let replayed = call_redirect(
            &call_deps,
            RedirectCallParams {
                identifier: subject.declaration.identifier(),
                plan_params: apply_plan,
            },
            RedirectExecutionPayload {
                idempotency_key: apply_key,
                envelope: RedirectInvocationEnvelope::ResumeByKey,
            },
        )
        .await
        .map_err(
            |source| RedirectPortContractViolation::UnexpectedPortError {
                check,
                operation: RedirectOperationKind::BackupAndApply,
                source: Box::new(source),
            },
        )?;
        let expected_forms =
            RedirectOutputSlotForms::from_validated_slots(RedirectOutputSlotFormsParams {
                operation: RedirectOperationKind::BackupAndApply,
                scope_form,
            });
        let _ = replayed.verify_receipt(&expected_forms).map_err(|source| {
            RedirectPortContractViolation::OutputReceiptFailure {
                check,
                operation: RedirectOperationKind::BackupAndApply,
                source: Box::new(source),
            }
        })?;
        if replayed != first {
            return Err(RedirectPortContractViolation::StateInvariantViolation {
                check,
                operation: RedirectOperationKind::BackupAndApply,
                detail: "ResumeByKey replay diverged from originally settled RedirectOutput"
                    .to_owned(),
            });
        }
        verified = verified.saturating_add(1);
    }
    Ok(verified)
}
