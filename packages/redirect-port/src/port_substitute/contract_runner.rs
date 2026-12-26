//! Reusable four-slot port-contract runner [`run_redirect_port_contract`] verifying both [`super::RedirectPortSubstitute`] and real adapter implementations across all ten [`super::RedirectPortContractCheck`] checks.

use std::sync::{Arc, Mutex};

use boundary_wrappers::idempotency_primitives::MIN_ISSUED_AT_UNIX_MILLIS;

use crate::call::{
    RedirectContractRunnerDeps, RedirectContractRunnerParams, RedirectContractRunnerPayload,
    RedirectMemberFactory, RedirectPortHandle, run_redirect_consumer_contract,
    run_redirect_producer_contract,
};
use crate::error::RedirectError;

use super::contract_batches::build_contract_batches;
use super::contract_checks_drift_and_recovery::{
    check_fail_closed_drift_refusal, check_force_restore_over_drift,
    check_idempotent_resume_by_key_replay,
};
use super::contract_checks_lifecycle::{
    check_finalizer_and_post_finalize_revert, check_multi_scope_isolation,
    check_prior_absent_apply_and_restore, check_prior_present_passthrough_preservation,
};
use super::contract_checks_reconcile::{
    check_key_payload_mismatch_and_recovery, check_lapsed_lease_reconciliation,
};
use super::identifiers_and_errors::lock_state;
use super::interface::{
    PrepareRedirectPortContractSubjectParams, PrepareRedirectPortContractSubjectPayload,
    RedirectPortContractCheck, RedirectPortContractReport, RedirectPortContractRunnerDeps,
    RedirectPortContractRunnerFuture, RedirectPortContractRunnerParams,
    RedirectPortContractRunnerPayload, RedirectPortContractViolation,
};

fn build_member_factory_bridge(
    deps: &RedirectPortContractRunnerDeps,
    initial_unix_millis: u64,
    fallback_port: RedirectPortHandle,
    captured_prep_error: Arc<Mutex<Option<Box<RedirectError>>>>,
) -> RedirectMemberFactory {
    let factory = Arc::clone(&deps.subject_factory);
    Arc::new(move || {
        match factory.prepare_port_contract_subject(
            PrepareRedirectPortContractSubjectParams {
                initial_unix_millis,
            },
            PrepareRedirectPortContractSubjectPayload {
                initial_host_configs: Vec::new(),
            },
        ) {
            Ok(subject) => subject.port,
            Err(err) => {
                let mut guard = lock_state(&captured_prep_error);
                if guard.is_none() {
                    *guard = Some(err);
                }
                Arc::clone(&fallback_port)
            }
        }
    })
}

async fn run_baseline_pair(
    call_deps: &RedirectContractRunnerDeps,
    declaration: &crate::declaration::RedirectMemberDeclaration,
    seed: [u8; 32],
    sample_count: u32,
    captured_prep_error: &Arc<Mutex<Option<Box<RedirectError>>>>,
) -> Result<u32, RedirectPortContractViolation> {
    let call_params = RedirectContractRunnerParams {
        declaration,
        seed,
        sample_count,
    };
    let prod_res = run_redirect_producer_contract(
        call_deps,
        call_params,
        RedirectContractRunnerPayload {
            regression_cases: Vec::new(),
        },
    )
    .await;
    if let Some(prep_err) = lock_state(captured_prep_error).take() {
        return Err(RedirectPortContractViolation::SubjectPreparation {
            check: RedirectPortContractCheck::BaselineProducerAndConsumer,
            source: prep_err,
        });
    }
    let prod_ok =
        prod_res.map_err(|v| RedirectPortContractViolation::BaselineCallContract(Box::new(v)))?;

    let cons_res = run_redirect_consumer_contract(
        call_deps,
        call_params,
        RedirectContractRunnerPayload {
            regression_cases: Vec::new(),
        },
    )
    .await;
    if let Some(prep_err) = lock_state(captured_prep_error).take() {
        return Err(RedirectPortContractViolation::SubjectPreparation {
            check: RedirectPortContractCheck::BaselineProducerAndConsumer,
            source: prep_err,
        });
    }
    let cons_ok =
        cons_res.map_err(|v| RedirectPortContractViolation::BaselineCallContract(Box::new(v)))?;

    let prod_u32 = u32::try_from(prod_ok.cases_verified).unwrap_or(u32::MAX);
    let cons_u32 = u32::try_from(cons_ok.cases_verified).unwrap_or(u32::MAX);
    Ok(prod_u32.saturating_add(cons_u32))
}

/// Runs all ten closed [`RedirectPortContractCheck`] checks across replayed regression cases and deterministic seeded `proptest` samples against any [`super::IRedirectPortContractSubjectFactory`] subject (`SI-07`, `IC-06`, `XA-03`).
///
/// # Examples
///
/// ```
/// // Covers: SI-07@v3, IC-06@v3, XA-03@v3, BRANCH-PORT-CONTRACT-BASELINE-CALL-CONTRACTS, BRANCH-PORT-CONTRACT-LIFECYCLE-AND-PASSTHROUGH, BRANCH-PORT-CONTRACT-DRIFT-FAIL-CLOSED-AND-FORCE-RESTORE, BRANCH-PORT-CONTRACT-REPLAY-MISMATCH-RECONCILE-AND-ISOLATION
/// // Contract: run_redirect_port_contract verifies all ten RedirectPortContractCheck suites against RedirectPortSubstituteSubjectFactory and returns verified_check_count == 10.
/// // Arrange: validated RedirectPortSubstituteSubjectFactory wrapped in RedirectPortContractRunnerDeps with sample_count == 1.
/// // Act: invoke run_redirect_port_contract and poll the returned Send future to completion.
/// // Assert: resolves to Ok with member_identifier == Npm, verified_check_count == 10, and verified_case_count >= 10.
/// use std::sync::Arc;
/// use std::task::{Context, Poll, Waker};
///
/// use redirect_port::declaration::RedirectIdentifier;
/// use redirect_port::port_substitute::{
///     RedirectPortContractRunnerDepsOverrides, RedirectPortContractRunnerParamsOverrides,
///     RedirectPortContractRunnerPayloadOverrides, build_redirect_port_contract_runner_deps,
///     build_redirect_port_contract_runner_params, build_redirect_port_contract_runner_payload,
///     build_redirect_port_substitute_subject_factory, run_redirect_port_contract,
/// };
///
/// // Arrange
/// let factory = Arc::new(build_redirect_port_substitute_subject_factory(
///     Default::default(),
/// ));
/// let deps = build_redirect_port_contract_runner_deps(
///     factory,
///     RedirectPortContractRunnerDepsOverrides,
/// );
/// let params = build_redirect_port_contract_runner_params(
///     RedirectPortContractRunnerParamsOverrides {
///         sample_count: Some(1),
///         ..Default::default()
///     },
/// );
/// let payload = build_redirect_port_contract_runner_payload(
///     RedirectPortContractRunnerPayloadOverrides::default(),
/// );
///
/// // Act
/// let mut fut = run_redirect_port_contract(&deps, params, payload);
/// let mut cx = Context::from_waker(Waker::noop());
/// let report = match fut.as_mut().poll(&mut cx) {
///     Poll::Ready(res) => res?,
///     Poll::Pending => return Err("ready future unexpectedly returned Pending".into()),
/// };
///
/// // Assert
/// assert_eq!(report.member_identifier, RedirectIdentifier::Npm);
/// assert_eq!(report.verified_check_count, 10);
/// assert!(report.verified_case_count >= 10);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn run_redirect_port_contract<'a>(
    deps: &'a RedirectPortContractRunnerDeps,
    params: RedirectPortContractRunnerParams,
    payload: RedirectPortContractRunnerPayload,
) -> RedirectPortContractRunnerFuture<'a> {
    if params.sample_count == 0 {
        return Box::pin(std::future::ready(Err(
            RedirectPortContractViolation::ZeroSamplesConfigured,
        )));
    }
    if params.initial_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS {
        return Box::pin(std::future::ready(Err(
            RedirectPortContractViolation::ZeroInitialTimestampConfigured,
        )));
    }

    // Generate all deterministic seeded proptest sample batches synchronously ahead of .await.
    let prebuilt = build_contract_batches(deps, params, &payload);

    Box::pin(async move {
        let batches = prebuilt?;
        let mut total_cases = 0_u32;
        let mut key_counter = 1_u64;

        let captured_prep_error: Arc<Mutex<Option<Box<RedirectError>>>> =
            Arc::new(Mutex::new(None));
        let bridge_factory = build_member_factory_bridge(
            deps,
            params.initial_unix_millis,
            batches.fallback_port,
            Arc::clone(&captured_prep_error),
        );
        let call_deps = RedirectContractRunnerDeps {
            build_member: bridge_factory,
        };

        // 1. Replay persisted regression cases first.
        for (check, reg_seed, reg_samples) in &batches.regression_batches {
            let reg_params = RedirectPortContractRunnerParams {
                seed: *reg_seed,
                sample_count: 1,
                initial_unix_millis: params.initial_unix_millis,
            };
            let reg_verified = match check {
                RedirectPortContractCheck::BaselineProducerAndConsumer => {
                    run_baseline_pair(
                        &call_deps,
                        &batches.initial_declaration,
                        *reg_seed,
                        1,
                        &captured_prep_error,
                    )
                    .await?
                }
                RedirectPortContractCheck::PriorAbsentApplyAndRestore => {
                    check_prior_absent_apply_and_restore(
                        deps,
                        reg_params,
                        batches.primary_scope_form,
                        reg_samples,
                        &mut key_counter,
                    )
                    .await?
                }
                RedirectPortContractCheck::PriorPresentPassthroughPreservation => {
                    check_prior_present_passthrough_preservation(
                        deps,
                        reg_params,
                        batches.primary_scope_form,
                        reg_samples,
                        &mut key_counter,
                    )
                    .await?
                }
                RedirectPortContractCheck::FinalizerAndPostFinalizeRevert => {
                    check_finalizer_and_post_finalize_revert(
                        deps,
                        reg_params,
                        batches.primary_scope_form,
                        reg_samples,
                        &mut key_counter,
                    )
                    .await?
                }
                RedirectPortContractCheck::FailClosedDriftRefusal => {
                    check_fail_closed_drift_refusal(
                        deps,
                        reg_params,
                        batches.primary_scope_form,
                        reg_samples,
                        &mut key_counter,
                    )
                    .await?
                }
                RedirectPortContractCheck::ForceRestoreOverDrift => {
                    check_force_restore_over_drift(
                        deps,
                        reg_params,
                        batches.primary_scope_form,
                        reg_samples,
                        &mut key_counter,
                    )
                    .await?
                }
                RedirectPortContractCheck::IdempotentResumeByKeyReplay => {
                    check_idempotent_resume_by_key_replay(
                        deps,
                        reg_params,
                        batches.primary_scope_form,
                        reg_samples,
                        &mut key_counter,
                    )
                    .await?
                }
                RedirectPortContractCheck::KeyPayloadMismatchAndRecovery => {
                    check_key_payload_mismatch_and_recovery(
                        deps,
                        reg_params,
                        batches.primary_scope_form,
                        reg_samples,
                        &mut key_counter,
                    )
                    .await?
                }
                RedirectPortContractCheck::LapsedLeaseReconciliation => {
                    check_lapsed_lease_reconciliation(
                        deps,
                        reg_params,
                        batches.primary_scope_form,
                        reg_samples,
                        &mut key_counter,
                    )
                    .await?
                }
                RedirectPortContractCheck::MultiScopeIsolation => {
                    if let Some(sample) = reg_samples.first() {
                        check_multi_scope_isolation(deps, reg_params, sample, &mut key_counter)
                            .await?
                    } else {
                        0_u32
                    }
                }
            };
            total_cases = total_cases.saturating_add(reg_verified);
        }

        // 2. Run all ten port-contract checks over the primary seeded batches.
        total_cases = total_cases.saturating_add(
            run_baseline_pair(
                &call_deps,
                &batches.initial_declaration,
                params.seed,
                params.sample_count,
                &captured_prep_error,
            )
            .await?,
        );
        total_cases = total_cases.saturating_add(
            check_prior_absent_apply_and_restore(
                deps,
                params,
                batches.primary_scope_form,
                &batches.prior_absent_samples,
                &mut key_counter,
            )
            .await?,
        );
        total_cases = total_cases.saturating_add(
            check_prior_present_passthrough_preservation(
                deps,
                params,
                batches.primary_scope_form,
                &batches.prior_present_samples,
                &mut key_counter,
            )
            .await?,
        );
        total_cases = total_cases.saturating_add(
            check_finalizer_and_post_finalize_revert(
                deps,
                params,
                batches.primary_scope_form,
                &batches.finalizer_samples,
                &mut key_counter,
            )
            .await?,
        );
        total_cases = total_cases.saturating_add(
            check_fail_closed_drift_refusal(
                deps,
                params,
                batches.primary_scope_form,
                &batches.fail_closed_samples,
                &mut key_counter,
            )
            .await?,
        );
        total_cases = total_cases.saturating_add(
            check_force_restore_over_drift(
                deps,
                params,
                batches.primary_scope_form,
                &batches.force_restore_samples,
                &mut key_counter,
            )
            .await?,
        );
        total_cases = total_cases.saturating_add(
            check_idempotent_resume_by_key_replay(
                deps,
                params,
                batches.primary_scope_form,
                &batches.replay_samples,
                &mut key_counter,
            )
            .await?,
        );
        total_cases = total_cases.saturating_add(
            check_key_payload_mismatch_and_recovery(
                deps,
                params,
                batches.primary_scope_form,
                &batches.mismatch_samples,
                &mut key_counter,
            )
            .await?,
        );
        total_cases = total_cases.saturating_add(
            check_lapsed_lease_reconciliation(
                deps,
                params,
                batches.primary_scope_form,
                &batches.reconcile_samples,
                &mut key_counter,
            )
            .await?,
        );
        total_cases = total_cases.saturating_add(
            check_multi_scope_isolation(deps, params, &batches.isolation_sample, &mut key_counter)
                .await?,
        );

        Ok(RedirectPortContractReport {
            member_identifier: batches.initial_declaration.identifier(),
            verified_check_count: u16::try_from(RedirectPortContractCheck::ALL.len())
                .unwrap_or(10_u16),
            verified_case_count: total_cases,
        })
    })
}
