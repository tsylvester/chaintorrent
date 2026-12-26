//! Reusable asynchronous port-contract runner [`run_lifecycle_port_contract`] verifying [`super::LifecyclePortSubstitute`] and OS lifecycle adapters across all ten closed [`super::LifecyclePortContractCheck`] checks.

use boundary_wrappers::idempotency_primitives::MIN_ISSUED_AT_UNIX_MILLIS;

use crate::call::{
    LifecycleConsumerContractParams, LifecycleConsumerContractPayload,
    LifecycleProducerContractParams, LifecycleProducerContractPayload,
    MAX_LIFECYCLE_CONTRACT_CASES_PER_FORM, run_lifecycle_consumer_contract,
    run_lifecycle_producer_contract,
};

use super::contract_checks_custody::{
    check_idempotent_replay_mismatch_and_live_lease,
    check_pre_custody_and_strict_single_use_recovery,
};
use super::contract_checks_lifecycle::{
    check_compensable_install_and_compensate, check_compensable_install_and_finalize,
    check_single_instance_lock_contention_and_ttl,
};
use super::contract_checks_reconcile::{
    check_reconcile_conflict_and_escalation, check_reconcile_host_applied_and_resumed,
};
use super::contract_checks_resumable::check_resumable_service_lifecycle;
use super::contract_helpers::{add_cases, increment_check, make_call_deps, prepare_subject};
use super::interface_contract::{
    LifecyclePortContractDeps, LifecyclePortContractFuture, LifecyclePortContractParams,
    LifecyclePortContractPayload, LifecyclePortContractReport,
};
use super::interface_errors::{LifecyclePortContractError, LifecyclePortContractReturn};
use super::interface_identifiers_and_errors::LifecyclePortContractCheck;

/// Executes the reusable `lifecycle-port` port-contract verification suite over isolated subjects from `deps.subject_factory`.
///
/// # Examples
///
/// ```
/// // Covers: SI-06@v2, IC-03@v2, XA-03@v2, BRANCH-PORT-CONTRACT-SUCCESS
/// // Contract: run_lifecycle_port_contract verifies baseline producer/consumer conformance, lock contention, Compensable/Resumable service lifecycle, idempotent replay, single-use recovery, and all five reconcile_lifecycle paths over LifecycleSubstituteSubjectFactory.
/// // Arrange: a validated LifecycleSubstituteSubjectFactory, cases_per_form = 1, and require_fault_injection = true.
/// // Act: invoke run_lifecycle_port_contract and poll the returned Send future synchronously via Waker::noop().
/// // Assert: resolves to Ok(LifecyclePortContractReport) reporting LifecycleIdentifier::Systemd, verified_check_count == 10, and verified_case_count > 0.
/// use std::pin::pin;
/// use std::sync::Arc;
/// use std::task::{Context, Poll, Waker};
///
/// use lifecycle_port::declaration::LifecycleIdentifier;
/// use lifecycle_port::port_substitute::{
///     LifecyclePortContractParamsOverrides, build_lifecycle_port_contract_deps,
///     build_lifecycle_port_contract_params, build_lifecycle_port_contract_payload,
///     build_lifecycle_substitute_subject_factory, run_lifecycle_port_contract,
/// };
///
/// // Arrange
/// let factory = build_lifecycle_substitute_subject_factory(Default::default());
/// let deps = build_lifecycle_port_contract_deps(Arc::new(factory), Default::default());
/// let params = build_lifecycle_port_contract_params(LifecyclePortContractParamsOverrides {
///     cases_per_form: Some(1),
///     require_fault_injection: Some(true),
///     ..Default::default()
/// });
/// let payload = build_lifecycle_port_contract_payload(Default::default());
///
/// // Act
/// let mut fut = pin!(run_lifecycle_port_contract(&deps, params, payload));
/// let mut cx = Context::from_waker(Waker::noop());
/// let report = match fut.as_mut().poll(&mut cx) {
///     Poll::Ready(result) => result?,
///     Poll::Pending => return Err("port contract future unexpectedly pending".into()),
/// };
///
/// // Assert
/// assert_eq!(report.member, LifecycleIdentifier::Systemd);
/// assert_eq!(report.verified_check_count, 10);
/// assert!(report.verified_case_count > 0);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[must_use]
pub fn run_lifecycle_port_contract<'a>(
    deps: &'a LifecyclePortContractDeps,
    params: LifecyclePortContractParams,
    payload: LifecyclePortContractPayload,
) -> LifecyclePortContractFuture<'a> {
    Box::pin(execute_port_contract(deps, params, payload))
}

async fn execute_port_contract(
    deps: &LifecyclePortContractDeps,
    params: LifecyclePortContractParams,
    payload: LifecyclePortContractPayload,
) -> LifecyclePortContractReturn {
    if params.cases_per_form == 0 || params.cases_per_form > MAX_LIFECYCLE_CONTRACT_CASES_PER_FORM {
        return Err(LifecyclePortContractError::CasesPerFormOutOfBounds {
            cases_per_form: params.cases_per_form,
            max_cases_per_form: MAX_LIFECYCLE_CONTRACT_CASES_PER_FORM,
        });
    }
    if params.initial_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS {
        return Err(LifecyclePortContractError::ZeroInitialTimestampConfigured);
    }

    let mut verified_check_count = 0_u16;
    let mut verified_case_count = 0_usize;

    // Check 1: RegisteredSubjectAndParameterBounds
    let probe = prepare_subject(
        deps,
        params.initial_unix_millis,
        LifecyclePortContractCheck::RegisteredSubjectAndParameterBounds,
    )?;
    if params.require_fault_injection && probe.fault_injector.is_none() {
        return Err(LifecyclePortContractError::FaultInjectorRequired);
    }
    let member = probe.declaration.identifier();
    drop(probe);
    increment_check(&mut verified_check_count)?;
    add_cases(&mut verified_case_count, 1)?;

    // Check 2: BaselineProducerAndConsumerConformance
    let baseline_check = LifecyclePortContractCheck::BaselineProducerAndConsumerConformance;
    let producer_subject = prepare_subject(deps, params.initial_unix_millis, baseline_check)?;
    let producer_deps = make_call_deps(producer_subject.declaration, producer_subject.call_port);
    let producer_report = run_lifecycle_producer_contract(
        &producer_deps,
        LifecycleProducerContractParams {
            identifier: member,
            cases_per_form: params.cases_per_form,
        },
        LifecycleProducerContractPayload {
            seed: payload.seed,
            regression_cases: payload.regression_cases.clone(),
        },
    )
    .await
    .map_err(|source| LifecyclePortContractError::BaselineCallContract {
        check: baseline_check,
        source: Box::new(source),
    })?;
    add_cases(&mut verified_case_count, producer_report.cases_verified)?;

    let consumer_subject = prepare_subject(deps, params.initial_unix_millis, baseline_check)?;
    let consumer_deps = make_call_deps(consumer_subject.declaration, consumer_subject.call_port);
    let consumer_report = run_lifecycle_consumer_contract(
        &consumer_deps,
        LifecycleConsumerContractParams {
            identifier: member,
            cases_per_form: params.cases_per_form,
        },
        LifecycleConsumerContractPayload {
            seed: payload.seed,
            regression_cases: payload.regression_cases,
        },
    )
    .await
    .map_err(|source| LifecyclePortContractError::BaselineCallContract {
        check: baseline_check,
        source: Box::new(source),
    })?;
    add_cases(
        &mut verified_case_count,
        consumer_report.accepted_cases_verified,
    )?;
    add_cases(
        &mut verified_case_count,
        consumer_report.refusal_cases_verified,
    )?;
    increment_check(&mut verified_check_count)?;

    // Check 3: SingleInstanceLockContentionAndTtlExpiry
    let lock_cases =
        check_single_instance_lock_contention_and_ttl(deps, params.initial_unix_millis).await?;
    add_cases(&mut verified_case_count, lock_cases)?;
    increment_check(&mut verified_check_count)?;

    // Check 4: CompensableServiceInstallAndFinalizeTransition
    if let Some(cases) =
        check_compensable_install_and_finalize(deps, params.initial_unix_millis).await?
    {
        add_cases(&mut verified_case_count, cases)?;
        increment_check(&mut verified_check_count)?;
    }

    // Check 5: CompensableServiceInstallAndCompensateRollback
    if let Some(cases) =
        check_compensable_install_and_compensate(deps, params.initial_unix_millis).await?
    {
        add_cases(&mut verified_case_count, cases)?;
        increment_check(&mut verified_check_count)?;
    }

    // Check 6: ResumableServiceLifecycleAndRebootEnablement
    if let Some(cases) = check_resumable_service_lifecycle(deps, params.initial_unix_millis).await?
    {
        add_cases(&mut verified_case_count, cases)?;
        increment_check(&mut verified_check_count)?;
    }

    // Check 7: IdempotentReplayKeyMismatchAndLiveLeaseConflict
    let replay_cases =
        check_idempotent_replay_mismatch_and_live_lease(deps, params.initial_unix_millis).await?;
    add_cases(&mut verified_case_count, replay_cases)?;
    increment_check(&mut verified_check_count)?;

    // Check 8: PreCustodyAndStrictPrerequisiteSingleUseRecovery
    if let Some(cases) =
        check_pre_custody_and_strict_single_use_recovery(deps, params.initial_unix_millis).await?
    {
        add_cases(&mut verified_case_count, cases)?;
        increment_check(&mut verified_check_count)?;
    }

    // Check 9: LapsedLeaseReconciliationHostAppliedAndResumed
    if let Some(cases) =
        check_reconcile_host_applied_and_resumed(deps, params.initial_unix_millis).await?
    {
        add_cases(&mut verified_case_count, cases)?;
        increment_check(&mut verified_check_count)?;
    }

    // Check 10: LapsedLeaseReconciliationConflictAndEscalation
    if let Some(cases) =
        check_reconcile_conflict_and_escalation(deps, params.initial_unix_millis).await?
    {
        add_cases(&mut verified_case_count, cases)?;
        increment_check(&mut verified_check_count)?;
    }

    Ok(LifecyclePortContractReport {
        member,
        verified_check_count,
        verified_case_count,
    })
}
