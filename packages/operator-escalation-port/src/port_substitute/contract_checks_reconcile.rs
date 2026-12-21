//! End-to-end lapsed-lease reconciliation check (`ReconcileAbsentProbeAndFencedRetryDelivery`) wiring `idempotency-store-port` into [`crate::reconcile::reconcile_operator_escalation`] and [`crate::port::IOperatorEscalationPort::reconcile_incident`].

use std::collections::BTreeMap;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{FencingToken, IdempotencyScopeKind};
use idempotency_store_port::call::{
    IdempotencyStoreCallDepsOverrides, IdempotencyStoreRegisteredMemberOverrides,
    build_idempotency_store_call_deps, build_idempotency_store_registered_member,
};
use idempotency_store_port::declaration::{
    IdempotencyStoreIdentifier, build_idempotency_store_declaration,
};
use idempotency_store_port::port::IIdempotencyStorePort;
use idempotency_store_port::port_substitute::{
    IdempotencyStorePortSubstituteConstructorParamsOverrides,
    build_idempotency_store_port_substitute,
};

use crate::declaration::{EscalationCrashRepetition, EscalationRecordDisposition};
use crate::error::OperatorEscalationDisposition;
use crate::port::{ReconcileIncidentParams, ReconcileIncidentPayload};
use crate::reconcile::{
    EscalationReconcileExecutionContext, EscalationRecordReconcileOutcome,
    LapsedEscalationBatchReconcileRequest, OperatorEscalationAbsentSinkPolicy,
    OperatorEscalationReconcileDeps, OperatorEscalationReconcilePayload,
    OperatorEscalationReconcileRequest, OperatorEscalationReconcileSuccessReturn,
    SingleEscalationReconcileRequest, reconcile_operator_escalation,
};

use super::contract_helpers::{
    assert_error_classification, build_deterministic_alert, build_deterministic_stage_key,
    compute_alert_fingerprint_checked, plan_params_for_alert_form, prepare_subject,
    scope_kind_for_form, single_member_map_for_subject,
};
use super::contract_reconcile_seed::{
    SeedLapsedLeaseParams, advance_store_past_lease, build_reconcile_params,
    build_reconcile_store_plan_params, output_products_slot0_form, seed_lapsed_lease,
};
use super::interface::{
    IOperatorEscalationPortContractSubjectFactory, OperatorEscalationPortContractCheck,
    OperatorEscalationPortContractRunnerParams, OperatorEscalationPortContractViolation,
};
use super::interface_contract::InternalCheckCountReturn;

pub(super) async fn check_reconcile_absent_probe_and_fenced_retry(
    subject_factory: &dyn IOperatorEscalationPortContractSubjectFactory,
    params: OperatorEscalationPortContractRunnerParams,
) -> InternalCheckCountReturn {
    let check = OperatorEscalationPortContractCheck::ReconcileAbsentProbeAndFencedRetryDelivery;
    let prepared =
        prepare_subject(subject_factory, check, None, params.initial_unix_millis).await?;
    let Some(&alert_form) = prepared
        .declaration
        .accepted_incident_alert_forms()
        .iter()
        .next()
    else {
        return Err(Box::new(
            OperatorEscalationPortContractViolation::ReceiptOrStateInvariantMismatch { check },
        ));
    };
    let store_decl = build_idempotency_store_declaration(Default::default());
    let store_sub = Arc::new(build_idempotency_store_port_substitute(
        IdempotencyStorePortSubstituteConstructorParamsOverrides {
            declaration: Some(store_decl.clone()),
            initial_unix_millis: Some(prepared.current_unix_millis),
            ..Default::default()
        },
    ));
    let store_cloned = Arc::clone(&store_sub);
    let store_port: Arc<dyn IIdempotencyStorePort> = store_cloned;
    let store_deps = build_idempotency_store_call_deps(IdempotencyStoreCallDepsOverrides {
        members: Some(BTreeMap::from([(
            IdempotencyStoreIdentifier::Redb,
            build_idempotency_store_registered_member(
                store_port,
                IdempotencyStoreRegisteredMemberOverrides {
                    declaration: Some(store_decl),
                },
            ),
        )])),
    });
    let store_plan_params = build_reconcile_store_plan_params(prepared.timing_policy);
    let reconcile_deps = OperatorEscalationReconcileDeps {
        idempotency_store: store_deps.clone(),
        escalation_members: single_member_map_for_subject(&prepared),
    };
    let plan_params = plan_params_for_alert_form(alert_form);
    let scope_kind = scope_kind_for_form(alert_form);
    let run_key = build_deterministic_stage_key(
        check,
        IdempotencyScopeKind::SagaRun,
        params.deterministic_seed,
        3_000_u64,
        prepared.current_unix_millis,
    )?;

    // 1. Seed key_retry and key_no_effect, lapse both leases
    let key_retry = build_deterministic_stage_key(
        check,
        scope_kind,
        params.deterministic_seed,
        3_001_u64,
        prepared.current_unix_millis,
    )?;
    let alert_retry = build_deterministic_alert(check, alert_form, key_retry, 1_u32)?;
    let fp_retry =
        compute_alert_fingerprint_checked(check, &alert_retry, &prepared.digest_witness)?;
    let initial_token_retry = seed_lapsed_lease(SeedLapsedLeaseParams {
        check,
        store_deps: &store_deps,
        store_plan_params: &store_plan_params,
        run_key,
        stage_key: key_retry,
        fingerprint: fp_retry,
        expected_outcome_form: output_products_slot0_form(),
    })
    .await?;

    let key_no_effect = build_deterministic_stage_key(
        check,
        scope_kind,
        params.deterministic_seed,
        3_002_u64,
        prepared.current_unix_millis,
    )?;
    let alert_no_effect = build_deterministic_alert(check, alert_form, key_no_effect, 1_u32)?;
    let fp_no_effect =
        compute_alert_fingerprint_checked(check, &alert_no_effect, &prepared.digest_witness)?;
    let _ = seed_lapsed_lease(SeedLapsedLeaseParams {
        check,
        store_deps: &store_deps,
        store_plan_params: &store_plan_params,
        run_key,
        stage_key: key_no_effect,
        fingerprint: fp_no_effect,
        expected_outcome_form: output_products_slot0_form(),
    })
    .await?;

    advance_store_past_lease(check, &store_sub, &store_plan_params)?;
    let obs_ts_1 = prepared
        .current_unix_millis
        .saturating_add(prepared.timing_policy.lease_duration_millis())
        .saturating_add(1_000_u64);

    // 2. SingleKey absent probe under AwaitRetry -> RetryPending
    let await_out = reconcile_operator_escalation(
        &reconcile_deps,
        build_reconcile_params(
            prepared.declaration.identifier(),
            plan_params,
            prepared.declaration.crash_repetition(),
            OperatorEscalationAbsentSinkPolicy::AwaitRetry,
            store_plan_params.clone(),
        ),
        OperatorEscalationReconcilePayload {
            execution_context: EscalationReconcileExecutionContext {
                run_key,
                reconcile_started_at_unix_millis: obs_ts_1,
            },
            request: OperatorEscalationReconcileRequest::SingleKey(
                SingleEscalationReconcileRequest {
                    stage_key: key_retry,
                    expected_fingerprint: Some(fp_retry),
                    retry_alert: None,
                },
            ),
            upstream_descriptors: None,
            digest_witness: Some(prepared.digest_witness.clone()),
        },
    )
    .await
    .map_err(|source| {
        Box::new(
            OperatorEscalationPortContractViolation::UnexpectedReconcileError {
                check,
                source: Box::new(source),
            },
        )
    })?;
    if !matches!(
        await_out,
        OperatorEscalationReconcileSuccessReturn::SingleKey(ref outcome)
            if matches!(**outcome, EscalationRecordReconcileOutcome::RetryPending(_))
    ) {
        return Err(Box::new(
            OperatorEscalationPortContractViolation::ReceiptOrStateInvariantMismatch { check },
        ));
    }

    // 3. SingleKey absent probe under SettleNoEffect -> NoEffectSettled (for KeyDeduplicated)
    if prepared.declaration.crash_repetition() == EscalationCrashRepetition::KeyDeduplicated {
        let no_effect_out = reconcile_operator_escalation(
            &reconcile_deps,
            build_reconcile_params(
                prepared.declaration.identifier(),
                plan_params,
                prepared.declaration.crash_repetition(),
                OperatorEscalationAbsentSinkPolicy::SettleNoEffect,
                store_plan_params.clone(),
            ),
            OperatorEscalationReconcilePayload {
                execution_context: EscalationReconcileExecutionContext {
                    run_key,
                    reconcile_started_at_unix_millis: obs_ts_1,
                },
                request: OperatorEscalationReconcileRequest::SingleKey(
                    SingleEscalationReconcileRequest {
                        stage_key: key_no_effect,
                        expected_fingerprint: Some(fp_no_effect),
                        retry_alert: None,
                    },
                ),
                upstream_descriptors: None,
                digest_witness: Some(prepared.digest_witness.clone()),
            },
        )
        .await
        .map_err(|source| {
            Box::new(
                OperatorEscalationPortContractViolation::UnexpectedReconcileError {
                    check,
                    source: Box::new(source),
                },
            )
        })?;
        if !matches!(
            no_effect_out,
            OperatorEscalationReconcileSuccessReturn::SingleKey(ref outcome)
                if matches!(**outcome, EscalationRecordReconcileOutcome::NoEffectSettled(_))
        ) {
            return Err(Box::new(
                OperatorEscalationPortContractViolation::ReceiptOrStateInvariantMismatch { check },
            ));
        }
    }

    // 4. Advance store clock past reclaimed lease, then SingleKey with retry_alert: Some -> ReceiptCommitted, then repeat -> SettledReplay
    advance_store_past_lease(check, &store_sub, &store_plan_params)?;
    let obs_ts_2 = obs_ts_1
        .saturating_add(prepared.timing_policy.lease_duration_millis())
        .saturating_add(1_000_u64);
    let committed_out = reconcile_operator_escalation(
        &reconcile_deps,
        build_reconcile_params(
            prepared.declaration.identifier(),
            plan_params,
            prepared.declaration.crash_repetition(),
            OperatorEscalationAbsentSinkPolicy::AwaitRetry,
            store_plan_params.clone(),
        ),
        OperatorEscalationReconcilePayload {
            execution_context: EscalationReconcileExecutionContext {
                run_key,
                reconcile_started_at_unix_millis: obs_ts_2,
            },
            request: OperatorEscalationReconcileRequest::SingleKey(
                SingleEscalationReconcileRequest {
                    stage_key: key_retry,
                    expected_fingerprint: Some(fp_retry),
                    retry_alert: Some(alert_retry.clone()),
                },
            ),
            upstream_descriptors: None,
            digest_witness: Some(prepared.digest_witness.clone()),
        },
    )
    .await
    .map_err(|source| {
        Box::new(
            OperatorEscalationPortContractViolation::UnexpectedReconcileError {
                check,
                source: Box::new(source),
            },
        )
    })?;
    let committed_token: FencingToken = match committed_out {
        OperatorEscalationReconcileSuccessReturn::SingleKey(outcome) => match *outcome {
            EscalationRecordReconcileOutcome::ReceiptCommitted(rec) => {
                if rec.receipt_view.record_disposition != EscalationRecordDisposition::NewlyRecorded
                    || rec.active_fencing_token <= initial_token_retry
                {
                    return Err(Box::new(
                        OperatorEscalationPortContractViolation::ReceiptOrStateInvariantMismatch {
                            check,
                        },
                    ));
                }
                rec.active_fencing_token
            }
            EscalationRecordReconcileOutcome::SettledReplay(_)
            | EscalationRecordReconcileOutcome::NoEffectSettled(_)
            | EscalationRecordReconcileOutcome::RetryPending(_) => {
                return Err(Box::new(
                    OperatorEscalationPortContractViolation::ReceiptOrStateInvariantMismatch {
                        check,
                    },
                ));
            }
        },
        OperatorEscalationReconcileSuccessReturn::LapsedBatch(_) => {
            return Err(Box::new(
                OperatorEscalationPortContractViolation::ReceiptOrStateInvariantMismatch { check },
            ));
        }
    };

    let replay_out = reconcile_operator_escalation(
        &reconcile_deps,
        build_reconcile_params(
            prepared.declaration.identifier(),
            plan_params,
            prepared.declaration.crash_repetition(),
            OperatorEscalationAbsentSinkPolicy::AwaitRetry,
            store_plan_params.clone(),
        ),
        OperatorEscalationReconcilePayload {
            execution_context: EscalationReconcileExecutionContext {
                run_key,
                reconcile_started_at_unix_millis: obs_ts_2,
            },
            request: OperatorEscalationReconcileRequest::SingleKey(
                SingleEscalationReconcileRequest {
                    stage_key: key_retry,
                    expected_fingerprint: Some(fp_retry),
                    retry_alert: None,
                },
            ),
            upstream_descriptors: None,
            digest_witness: Some(prepared.digest_witness.clone()),
        },
    )
    .await
    .map_err(|source| {
        Box::new(
            OperatorEscalationPortContractViolation::UnexpectedReconcileError {
                check,
                source: Box::new(source),
            },
        )
    })?;
    if !matches!(
        replay_out,
        OperatorEscalationReconcileSuccessReturn::SingleKey(ref outcome)
            if matches!(**outcome, EscalationRecordReconcileOutcome::SettledReplay(_))
    ) {
        return Err(Box::new(
            OperatorEscalationPortContractViolation::ReceiptOrStateInvariantMismatch { check },
        ));
    }

    // 5. Superseded token direct check on reconcile_incident -> PreEffectFailure
    if committed_token > initial_token_retry {
        let stale_res = prepared
            .port
            .reconcile_incident(
                ReconcileIncidentParams { plan_params },
                ReconcileIncidentPayload {
                    idempotency_key: key_retry,
                    fencing_token: initial_token_retry,
                    expected_alert_fingerprint: fp_retry,
                    retry_alert: None,
                },
            )
            .await;
        match stale_res {
            Ok(_) => {
                return Err(Box::new(
                    OperatorEscalationPortContractViolation::ExpectedRefusalMissing {
                        check,
                        expected_disposition: OperatorEscalationDisposition::PreEffectFailure,
                        expected_refusal: None,
                    },
                ));
            }
            Err(err) => {
                assert_error_classification(
                    check,
                    &err,
                    OperatorEscalationDisposition::PreEffectFailure,
                    None,
                )?;
            }
        }
    }

    // 6. LapsedBatch reconciliation across a freshly seeded key
    let batch_key = build_deterministic_stage_key(
        check,
        scope_kind,
        params.deterministic_seed,
        3_003_u64,
        obs_ts_2,
    )?;
    let batch_alert = build_deterministic_alert(check, alert_form, batch_key, 1_u32)?;
    let batch_fp =
        compute_alert_fingerprint_checked(check, &batch_alert, &prepared.digest_witness)?;
    let _ = seed_lapsed_lease(SeedLapsedLeaseParams {
        check,
        store_deps: &store_deps,
        store_plan_params: &store_plan_params,
        run_key,
        stage_key: batch_key,
        fingerprint: batch_fp,
        expected_outcome_form: output_products_slot0_form(),
    })
    .await?;
    advance_store_past_lease(check, &store_sub, &store_plan_params)?;
    let obs_ts_3 = obs_ts_2
        .saturating_add(prepared.timing_policy.lease_duration_millis())
        .saturating_add(1_000_u64);
    let batch_out = reconcile_operator_escalation(
        &reconcile_deps,
        build_reconcile_params(
            prepared.declaration.identifier(),
            plan_params,
            prepared.declaration.crash_repetition(),
            OperatorEscalationAbsentSinkPolicy::AwaitRetry,
            store_plan_params,
        ),
        OperatorEscalationReconcilePayload {
            execution_context: EscalationReconcileExecutionContext {
                run_key,
                reconcile_started_at_unix_millis: obs_ts_3,
            },
            request: OperatorEscalationReconcileRequest::LapsedBatch(
                LapsedEscalationBatchReconcileRequest {
                    batch_limit: 8_u16,
                    resume_after_key: None,
                    filter: None,
                    retry_alerts_by_key: BTreeMap::from([(batch_key, batch_alert)]),
                },
            ),
            upstream_descriptors: None,
            digest_witness: Some(prepared.digest_witness.clone()),
        },
    )
    .await
    .map_err(|source| {
        Box::new(
            OperatorEscalationPortContractViolation::UnexpectedReconcileError {
                check,
                source: Box::new(source),
            },
        )
    })?;
    match batch_out {
        OperatorEscalationReconcileSuccessReturn::LapsedBatch(report) => {
            let committed_batch = report.reconciled_records.iter().any(|rec| {
                matches!(
                    rec,
                    EscalationRecordReconcileOutcome::ReceiptCommitted(committed)
                        if committed.stage_key == batch_key
                )
            });
            if !committed_batch {
                return Err(Box::new(
                    OperatorEscalationPortContractViolation::ReceiptOrStateInvariantMismatch {
                        check,
                    },
                ));
            }
        }
        OperatorEscalationReconcileSuccessReturn::SingleKey(_) => {
            return Err(Box::new(
                OperatorEscalationPortContractViolation::ReceiptOrStateInvariantMismatch { check },
            ));
        }
    }

    Ok(6_u32)
}
