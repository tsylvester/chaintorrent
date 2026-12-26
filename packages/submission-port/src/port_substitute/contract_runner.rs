//! Reusable eight-check `submission-port` port-contract runner [`run_submission_port_contract`] (`LC-13`, `LC07`, `RO-01`, `RO-02`, `XA-03`, `XA-11`, `X33`).

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::MIN_ISSUED_AT_UNIX_MILLIS;

use crate::call::{
    SubmissionCallDeps, SubmissionConsumerContractDeps, SubmissionConsumerContractParams,
    SubmissionConsumerContractPayload, SubmissionProducerContractDeps,
    SubmissionProducerContractParams, SubmissionProducerContractPayload,
    run_submission_consumer_contract, run_submission_producer_contract,
};
use crate::port::ISubmissionPort;

use super::contract_checks_confirmation::check_staged_chain_confirmation_and_receipt_query;
use super::contract_checks_lifecycle::check_lapsed_lease_store_reconciliation;
use super::contract_checks_policy::{
    check_explicit_nonce_replay_and_signature_invariance, check_nonzero_paid_self_funded_isolation,
};
use super::contract_checks_provisional::check_provisional_compensable_lifecycle;
use super::contract_checks_sponsorship_tls::{
    check_sponsorship_budget_and_quota_exhaustion, check_zero_rtt_rejecting_tls_profile_enforcement,
};
use super::contract_helpers::prepare_subject;
use super::interface::{
    MAX_PORT_CONTRACT_CASES, MIN_PORT_CONTRACT_CASES, SubmissionConfirmationMode,
    SubmissionPortContractCheck, SubmissionPortContractReport, SubmissionPortContractRunnerDeps,
    SubmissionPortContractRunnerFuture, SubmissionPortContractRunnerParams,
    SubmissionPortContractRunnerPayload, SubmissionPortContractRunnerReturn,
    SubmissionPortContractViolation,
};

async fn run_port_contract_inner(
    deps: &SubmissionPortContractRunnerDeps,
    params: SubmissionPortContractRunnerParams,
    payload: SubmissionPortContractRunnerPayload,
) -> SubmissionPortContractRunnerReturn {
    if !(MIN_PORT_CONTRACT_CASES..=MAX_PORT_CONTRACT_CASES).contains(&params.proptest_cases) {
        return Err(SubmissionPortContractViolation::InvalidCaseCount {
            actual_cases: params.proptest_cases,
            min_cases: MIN_PORT_CONTRACT_CASES,
            max_cases: MAX_PORT_CONTRACT_CASES,
        });
    }
    if params.initial_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS {
        return Err(SubmissionPortContractViolation::ZeroInitialTimestampConfigured);
    }

    // Prepare subject #0 to inspect declaration and validate target_chain_ids alignment.
    let probe_subject = prepare_subject(
        deps,
        SubmissionPortContractCheck::ProducerAndConsumerBaseline,
        params.initial_unix_millis,
        SubmissionConfirmationMode::ImmediateAtRequestedTier,
        None,
    )?;
    for &namespace in probe_subject.declaration.accepted_chain_namespaces() {
        let Some(chain_id) = payload.target_chain_ids.get(&namespace) else {
            return Err(SubmissionPortContractViolation::MissingTargetChainId { namespace });
        };
        if chain_id.namespace() != namespace {
            return Err(
                SubmissionPortContractViolation::TargetChainNamespaceMismatch {
                    expected_namespace: namespace,
                    actual_namespace: chain_id.namespace(),
                },
            );
        }
    }
    for (&expected_namespace, chain_id) in &payload.target_chain_ids {
        if chain_id.namespace() != expected_namespace {
            return Err(
                SubmissionPortContractViolation::TargetChainNamespaceMismatch {
                    expected_namespace,
                    actual_namespace: chain_id.namespace(),
                },
            );
        }
    }

    let member_identifier = probe_subject.declaration.identifier();
    let funding_mode = probe_subject.declaration.funding_mode();
    let mut verified_case_count = 0_u32;

    // Check 1: ProducerAndConsumerBaseline (isolated subjects #1 and #2).
    let producer_subject = prepare_subject(
        deps,
        SubmissionPortContractCheck::ProducerAndConsumerBaseline,
        params.initial_unix_millis,
        SubmissionConfirmationMode::ImmediateAtRequestedTier,
        None,
    )?;
    {
        let port_ref: &dyn ISubmissionPort = producer_subject.port.as_ref();
        let call_deps = SubmissionCallDeps {
            members: BTreeMap::from([(producer_subject.declaration.identifier(), port_ref)]),
        };
        let producer_deps = SubmissionProducerContractDeps {
            declaration: &producer_subject.declaration,
            call_deps: &call_deps,
        };
        let producer_out = run_submission_producer_contract(
            &producer_deps,
            SubmissionProducerContractParams {
                proptest_cases: params.proptest_cases,
                seed: params.seed,
            },
            SubmissionProducerContractPayload {
                target_chain_ids: payload.target_chain_ids.clone(),
                regression_cases: payload.producer_regressions,
            },
        )
        .await
        .map_err(|err| SubmissionPortContractViolation::BaselineCallContract(Box::new(err)))?;
        verified_case_count = verified_case_count
            .saturating_add(u32::try_from(producer_out.samples_verified).unwrap_or(u32::MAX))
            .saturating_add(u32::try_from(producer_out.regressions_replayed).unwrap_or(u32::MAX));
    }

    let consumer_subject = prepare_subject(
        deps,
        SubmissionPortContractCheck::ProducerAndConsumerBaseline,
        params.initial_unix_millis,
        SubmissionConfirmationMode::ImmediateAtRequestedTier,
        None,
    )?;
    {
        let port_ref: &dyn ISubmissionPort = consumer_subject.port.as_ref();
        let call_deps = SubmissionCallDeps {
            members: BTreeMap::from([(consumer_subject.declaration.identifier(), port_ref)]),
        };
        let consumer_deps = SubmissionConsumerContractDeps {
            declaration: &consumer_subject.declaration,
            call_deps: &call_deps,
        };
        let consumer_out = run_submission_consumer_contract(
            &consumer_deps,
            SubmissionConsumerContractParams {
                proptest_cases: params.proptest_cases,
                seed: params.seed.wrapping_add(1),
            },
            SubmissionConsumerContractPayload {
                target_chain_ids: payload.target_chain_ids.clone(),
                regression_cases: payload.consumer_regressions,
            },
        )
        .await
        .map_err(|err| SubmissionPortContractViolation::BaselineCallContract(Box::new(err)))?;
        verified_case_count = verified_case_count
            .saturating_add(
                u32::try_from(consumer_out.accepted_combinations_verified).unwrap_or(u32::MAX),
            )
            .saturating_add(
                u32::try_from(consumer_out.malformed_cases_verified).unwrap_or(u32::MAX),
            )
            .saturating_add(u32::try_from(consumer_out.regressions_replayed).unwrap_or(u32::MAX));
    }

    // Check 2: ExplicitNonceReplayAndSignatureInvariance (subject #3).
    verified_case_count = verified_case_count.saturating_add(
        check_explicit_nonce_replay_and_signature_invariance(
            deps,
            params.initial_unix_millis,
            &payload.target_chain_ids,
        )
        .await?,
    );

    // Check 3: NonzeroPaidSelfFundedIsolation (subject #4).
    verified_case_count = verified_case_count.saturating_add(
        check_nonzero_paid_self_funded_isolation(
            deps,
            params.initial_unix_millis,
            &payload.target_chain_ids,
        )
        .await?,
    );

    // Check 4: SponsorshipBudgetAndQuotaExhaustion (subject #5).
    verified_case_count = verified_case_count.saturating_add(
        check_sponsorship_budget_and_quota_exhaustion(
            deps,
            params.initial_unix_millis,
            &payload.target_chain_ids,
        )
        .await?,
    );

    // Check 5: ZeroRttRejectingTlsProfileEnforcement (subject #6).
    verified_case_count = verified_case_count.saturating_add(
        check_zero_rtt_rejecting_tls_profile_enforcement(
            deps,
            params.initial_unix_millis,
            &payload.target_chain_ids,
        )
        .await?,
    );

    // Check 6: StagedChainConfirmationAndReceiptQuery (subject #7).
    verified_case_count = verified_case_count.saturating_add(
        check_staged_chain_confirmation_and_receipt_query(
            deps,
            params.initial_unix_millis,
            &payload.target_chain_ids,
        )
        .await?,
    );

    // Check 7: ProvisionalCompensableLifecycle (subject #8).
    verified_case_count = verified_case_count.saturating_add(
        check_provisional_compensable_lifecycle(
            deps,
            params.initial_unix_millis,
            &payload.target_chain_ids,
        )
        .await?,
    );

    // Check 8: LapsedLeaseStoreReconciliation (subjects #9..#11).
    verified_case_count = verified_case_count.saturating_add(
        check_lapsed_lease_store_reconciliation(
            deps,
            params.initial_unix_millis,
            &payload.target_chain_ids,
        )
        .await?,
    );

    Ok(SubmissionPortContractReport {
        member_identifier,
        funding_mode,
        verified_check_count: u16::try_from(SubmissionPortContractCheck::ALL.len()).unwrap_or(8),
        verified_case_count,
    })
}

/// Reusable `submission-port` port-contract verification runner executing all eight [`SubmissionPortContractCheck`] checks over any [`super::ISubmissionPortContractSubjectFactory`] without branching on [`crate::declaration::SubmissionIdentifier`] variants (`LC-13`, `LC07`, `RO-01`, `RO-02`, `XA-03`, `XA-11`, `X33`).
///
/// # Examples
///
/// ```
/// // Covers: LC-13@v2, LC07@v2, RO-01@v2, RO-02@v2, XA-03@v2, XA-11@v2, X33@v2, BRANCH-PORT-CONTRACT-PASSED
/// // Contract: run_submission_port_contract executes all eight SubmissionPortContractCheck checks against SubmissionSubstituteSubjectFactory and returns a verified SubmissionPortContractReport.
/// // Arrange: a default SelfFunded SubmissionSubstituteSubjectFactory, runner deps, 1-case runner params, and default Base+Chain_PQ target chain payload.
/// // Act: invoke run_submission_port_contract and poll the returned Send future to completion.
/// // Assert: returns Ok(SubmissionPortContractReport) with SelfFunded, verified_check_count == 8, and positive verified_case_count.
/// use std::sync::Arc;
/// use std::task::{Context, Poll, Waker};
///
/// use submission_port::declaration::{SubmissionFundingMode, SubmissionIdentifier};
/// use submission_port::port_substitute::{
///     SubmissionPortContractRunnerParamsOverrides, build_submission_port_contract_runner_deps,
///     build_submission_port_contract_runner_params, build_submission_port_contract_runner_payload,
///     build_submission_substitute_subject_factory, run_submission_port_contract,
/// };
///
/// // Arrange
/// let factory = build_submission_substitute_subject_factory(Default::default());
/// let deps = build_submission_port_contract_runner_deps(Arc::new(factory), Default::default());
/// let params = build_submission_port_contract_runner_params(
///     SubmissionPortContractRunnerParamsOverrides {
///         proptest_cases: Some(1),
///         ..Default::default()
///     },
/// );
/// let payload = build_submission_port_contract_runner_payload(Default::default());
/// let mut cx = Context::from_waker(Waker::noop());
///
/// // Act
/// let mut fut = run_submission_port_contract(&deps, params, payload);
/// let report = match fut.as_mut().poll(&mut cx) {
///     Poll::Ready(res) => res?,
///     Poll::Pending => return Err("unexpected Poll::Pending".into()),
/// };
///
/// // Assert
/// assert_eq!(report.member_identifier, SubmissionIdentifier::SelfFunded);
/// assert_eq!(report.funding_mode, SubmissionFundingMode::SelfFunded);
/// assert_eq!(report.verified_check_count, 8);
/// assert!(report.verified_case_count > 0);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn run_submission_port_contract<'a>(
    deps: &'a SubmissionPortContractRunnerDeps,
    params: SubmissionPortContractRunnerParams,
    payload: SubmissionPortContractRunnerPayload,
) -> SubmissionPortContractRunnerFuture<'a> {
    Box::pin(run_port_contract_inner(deps, params, payload))
}
