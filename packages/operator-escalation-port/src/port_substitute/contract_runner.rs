//! Reusable four-slot port-contract runner [`run_operator_escalation_port_contract`] for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::MIN_ISSUED_AT_UNIX_MILLIS;

use super::contract_checks_dedup::{
    check_baseline_producer_and_consumer, check_fresh_deduplication_and_resume_replay,
    check_key_payload_mismatch_and_plan_form_refusal,
};
use super::contract_checks_faults::{
    check_live_lease_conflict_and_lapsed_recovery,
    check_outer_edge_dispositions_and_replayed_failure,
};
use super::contract_checks_reconcile::check_reconcile_absent_probe_and_fenced_retry;
use super::interface::{
    MAX_PORT_CONTRACT_SAMPLES_PER_FORM, MIN_PORT_CONTRACT_SAMPLES_PER_FORM,
    OperatorEscalationPortContractCheck, OperatorEscalationPortContractFaultCoverage,
    OperatorEscalationPortContractFuture, OperatorEscalationPortContractReport,
    OperatorEscalationPortContractRunnerDeps, OperatorEscalationPortContractRunnerParams,
    OperatorEscalationPortContractRunnerPayload, OperatorEscalationPortContractViolation,
};

/// Reusable port-contract runner verifying [`crate::port::IOperatorEscalationPort`] subjects across baseline conformance, fresh deduplication and `ResumeByKey` replay, key-payload and plan-form refusals, lapsed-lease reconciliation over `idempotency-store-port`, and optional fault-controller lease-lapse and outer-edge disposition checks (`XA-04@v2`).
///
/// # Examples
///
/// ```
/// // Covers: XA-04@v2, BRANCH-PORT-CONTRACT-ALL-CHECKS-VERIFIED
/// // Contract: run_operator_escalation_port_contract verifies all six OperatorEscalationPortContractCheck checks against OperatorEscalationSubstituteSubjectFactory under FullFaultAndLeaseInjection.
/// // Arrange: validated OperatorEscalationSubstituteSubjectFactory wired into OperatorEscalationPortContractRunnerDeps with sample_count_per_form 1.
/// // Act: invoke run_operator_escalation_port_contract and poll the ready future.
/// // Assert: returns Ok(report) covering OperatorEscalationPortContractCheck::ALL for OperatorEscalationIdentifier::Ipc with positive verified_case_count.
/// use std::collections::BTreeSet;
/// use std::future::Future;
/// use std::pin::pin;
/// use std::sync::Arc;
/// use std::task::{Context, Poll, Waker};
/// use operator_escalation_port::declaration::OperatorEscalationIdentifier;
/// use operator_escalation_port::port_substitute::{
///     OperatorEscalationPortContractCheck,
///     OperatorEscalationPortContractRunnerDepsOverrides,
///     OperatorEscalationPortContractRunnerParamsOverrides,
///     OperatorEscalationPortContractRunnerPayloadOverrides,
///     build_operator_escalation_port_contract_runner_deps,
///     build_operator_escalation_port_contract_runner_params,
///     build_operator_escalation_port_contract_runner_payload,
///     build_operator_escalation_substitute_subject_factory,
///     run_operator_escalation_port_contract,
/// };
///
/// // Arrange
/// let factory = build_operator_escalation_substitute_subject_factory(Default::default());
/// let deps = build_operator_escalation_port_contract_runner_deps(
///     Arc::new(factory),
///     OperatorEscalationPortContractRunnerDepsOverrides,
/// );
/// let params = build_operator_escalation_port_contract_runner_params(
///     OperatorEscalationPortContractRunnerParamsOverrides {
///         sample_count_per_form: Some(1),
///         deterministic_seed: Some(0x0042_CAFE),
///         ..Default::default()
///     },
/// );
/// let waker = Waker::noop();
/// let mut cx = Context::from_waker(waker);
///
/// // Act
/// let report = match pin!(run_operator_escalation_port_contract(
///     &deps,
///     params,
///     build_operator_escalation_port_contract_runner_payload(
///         OperatorEscalationPortContractRunnerPayloadOverrides,
///     ),
/// ))
/// .as_mut()
/// .poll(&mut cx)
/// {
///     Poll::Ready(res) => res?,
///     Poll::Pending => unreachable!("in-memory port contract resolves immediately"),
/// };
///
/// // Assert
/// assert_eq!(report.member_identifier, OperatorEscalationIdentifier::Ipc);
/// assert_eq!(
///     report.verified_checks,
///     BTreeSet::from(OperatorEscalationPortContractCheck::ALL)
/// );
/// assert!(report.verified_case_count > 0);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn run_operator_escalation_port_contract<'a>(
    deps: &'a OperatorEscalationPortContractRunnerDeps,
    params: OperatorEscalationPortContractRunnerParams,
    _payload: OperatorEscalationPortContractRunnerPayload,
) -> OperatorEscalationPortContractFuture<'a> {
    Box::pin(async move {
        if !(MIN_PORT_CONTRACT_SAMPLES_PER_FORM..=MAX_PORT_CONTRACT_SAMPLES_PER_FORM)
            .contains(&params.sample_count_per_form)
        {
            return Err(
                OperatorEscalationPortContractViolation::SampleCountOutOfBounds {
                    actual_samples: params.sample_count_per_form,
                    min_samples: MIN_PORT_CONTRACT_SAMPLES_PER_FORM,
                    max_samples: MAX_PORT_CONTRACT_SAMPLES_PER_FORM,
                },
            );
        }
        if params.initial_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS {
            return Err(OperatorEscalationPortContractViolation::ZeroInitialTimestampConfigured);
        }

        let factory = deps.subject_factory.as_ref();
        let mut verified_checks = BTreeSet::new();
        let mut verified_case_count: u32 = 0;

        let baseline = check_baseline_producer_and_consumer(factory, params)
            .await
            .map_err(|err| *err)?;
        let _ = verified_checks
            .insert(OperatorEscalationPortContractCheck::ProducerAndConsumerBaselineConformance);
        verified_case_count = verified_case_count.saturating_add(baseline.verified_cases);

        let dedup_cases = check_fresh_deduplication_and_resume_replay(factory, params)
            .await
            .map_err(|err| *err)?;
        let _ = verified_checks
            .insert(OperatorEscalationPortContractCheck::FreshDeduplicationAndResumeByKeyReplay);
        verified_case_count = verified_case_count.saturating_add(dedup_cases);

        let mismatch_cases = check_key_payload_mismatch_and_plan_form_refusal(factory, params)
            .await
            .map_err(|err| *err)?;
        let _ = verified_checks
            .insert(OperatorEscalationPortContractCheck::KeyPayloadMismatchAndPlanFormRefusal);
        verified_case_count = verified_case_count.saturating_add(mismatch_cases);

        let reconcile_cases = check_reconcile_absent_probe_and_fenced_retry(factory, params)
            .await
            .map_err(|err| *err)?;
        let _ = verified_checks.insert(
            OperatorEscalationPortContractCheck::ReconcileAbsentProbeAndFencedRetryDelivery,
        );
        verified_case_count = verified_case_count.saturating_add(reconcile_cases);

        match params.fault_coverage {
            OperatorEscalationPortContractFaultCoverage::FullFaultAndLeaseInjection => {
                let lease_cases = check_live_lease_conflict_and_lapsed_recovery(factory, params)
                    .await
                    .map_err(|err| *err)?;
                let _ = verified_checks.insert(
                    OperatorEscalationPortContractCheck::LiveLeaseConflictAndLapsedRecovery,
                );
                verified_case_count = verified_case_count.saturating_add(lease_cases);

                let fault_cases =
                    check_outer_edge_dispositions_and_replayed_failure(factory, params)
                        .await
                        .map_err(|err| *err)?;
                let _ = verified_checks.insert(
                    OperatorEscalationPortContractCheck::OuterEdgeDispositionsAndDataOnlyReplayedFailure,
                );
                verified_case_count = verified_case_count.saturating_add(fault_cases);
            }
            OperatorEscalationPortContractFaultCoverage::LiveServiceReachableOnly => {}
        }

        Ok(OperatorEscalationPortContractReport {
            member_identifier: baseline.member_identifier,
            verified_checks,
            verified_case_count,
        })
    })
}
