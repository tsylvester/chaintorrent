//! Reusable four-slot `Send`-future port-contract runner [`run_firewall_port_contract`] executing producer/consumer baselines and all stateful lifecycle, fallback, refusal, fencing, and reconciliation checks.

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::MIN_ISSUED_AT_UNIX_MILLIS;

use crate::call::{
    FirewallCallDeps, FirewallCallDepsConstructorParams, FirewallConsumerContractDeps,
    FirewallConsumerContractParams, FirewallConsumerContractPayload, FirewallProducerContractDeps,
    FirewallProducerContractParams, FirewallProducerContractPayload,
    MAX_FIREWALL_CONTRACT_SAMPLES_PER_FORM, MIN_FIREWALL_CONTRACT_SAMPLES_PER_FORM,
    run_firewall_consumer_contract, run_firewall_producer_contract,
};

use super::contract_checks::{
    check_compensable_lifecycle_and_rollback, check_privilege_and_consent_refusal_recovery,
    check_resumable_and_port_mapping_fallback,
};
use super::contract_checks_fencing::check_monotonic_fencing_and_superseded_rejection;
use super::contract_checks_reconcile::check_lapsed_lease_reconcile_paths;
use super::contract_helpers::prepare_subject;
use super::interface::{
    FirewallPortContractCheck, FirewallPortContractDeps, FirewallPortContractError,
    FirewallPortContractFailureDetail, FirewallPortContractFuture, FirewallPortContractParams,
    FirewallPortContractPayload, FirewallPortContractSuccessReturn, FirewallSubstituteState,
};

/// Executes all six closed [`FirewallPortContractCheck`] checks across producer/consumer baselines and stateful host firewall lifecycle, fallback, refusal, fencing, and lapsed-lease reconciliation paths (`SI-19`, `ST-06`, `XA-03`).
///
/// # Examples
///
/// ```
/// // Covers: SI-19@v2, ST-06@v2, XA-03@v2, BRANCH-PORT-CONTRACT-ALL-CHECKS-PASS
/// // Contract: run_firewall_port_contract verifies all six FirewallPortContractCheck checks against FirewallSubstituteSubjectFactory and reports verified_check_count == 6.
/// // Arrange: a validated FirewallSubstituteSubjectFactory wrapped in FirewallPortContractDeps and deterministic runner params.
/// // Act: invoke run_firewall_port_contract and poll the returned Send future to completion.
/// // Assert: returns Ok with identifier == Linux, verified_check_count == 6, and positive producer, consumer, and stateful transition counts.
/// use std::future::Future;
/// use std::pin::Pin;
/// use std::sync::Arc;
/// use std::task::{Context, Poll, Waker};
/// use firewall_port::declaration::FirewallIdentifier;
/// use firewall_port::port_substitute::{
///     FirewallPortContractDepsOverrides, FirewallPortContractParamsOverrides,
///     FirewallPortContractPayloadOverrides, build_firewall_port_contract_deps,
///     build_firewall_port_contract_params, build_firewall_port_contract_payload,
///     build_firewall_substitute_subject_factory, run_firewall_port_contract,
/// };
///
/// // Arrange
/// let factory = Arc::new(build_firewall_substitute_subject_factory(Default::default()));
/// let deps = build_firewall_port_contract_deps(factory, FirewallPortContractDepsOverrides);
/// let params = build_firewall_port_contract_params(FirewallPortContractParamsOverrides {
///     samples_per_form: Some(1),
///     ..Default::default()
/// });
/// let payload = build_firewall_port_contract_payload(
///     FirewallPortContractPayloadOverrides::default(),
/// );
///
/// // Act
/// let mut fut = run_firewall_port_contract(&deps, params, payload);
/// let mut cx = Context::from_waker(Waker::noop());
/// let report = match Pin::as_mut(&mut fut).poll(&mut cx) {
///     Poll::Ready(res) => res?,
///     Poll::Pending => return Err("ready port-contract future unexpectedly pending".into()),
/// };
///
/// // Assert
/// assert_eq!(report.identifier, FirewallIdentifier::Linux);
/// assert_eq!(report.verified_check_count, 6);
/// assert!(report.verified_producer_invocations > 0);
/// assert!(report.verified_consumer_cases > 0);
/// assert!(report.verified_stateful_transitions > 0);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn run_firewall_port_contract<'a>(
    deps: &'a FirewallPortContractDeps,
    params: FirewallPortContractParams,
    payload: FirewallPortContractPayload,
) -> FirewallPortContractFuture<'a> {
    Box::pin(async move {
        if params.samples_per_form < MIN_FIREWALL_CONTRACT_SAMPLES_PER_FORM
            || params.samples_per_form > MAX_FIREWALL_CONTRACT_SAMPLES_PER_FORM
        {
            return Err(FirewallPortContractError::SampleCountOutOfBounds {
                actual: params.samples_per_form,
                min: MIN_FIREWALL_CONTRACT_SAMPLES_PER_FORM,
                max: MAX_FIREWALL_CONTRACT_SAMPLES_PER_FORM,
            });
        }
        if params.initial_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS {
            return Err(FirewallPortContractError::ZeroInitialTimestamp);
        }

        let baseline_check = FirewallPortContractCheck::ProducerAndConsumerBaseline;
        let producer_subject = prepare_subject(
            deps,
            baseline_check,
            FirewallSubstituteState::Healthy,
            params.initial_unix_millis,
        )
        .await?;
        let identifier = producer_subject.registered_member.identifier();
        let producer_call_deps = FirewallCallDeps::try_new(FirewallCallDepsConstructorParams {
            members: BTreeMap::from([(identifier, producer_subject.registered_member)]),
        })
        .map_err(|err| {
            FirewallPortContractError::CheckFailed(Box::new(FirewallPortContractFailureDetail {
                check: baseline_check,
                diagnostic: format!("failed to construct producer FirewallCallDeps: {err}"),
            }))
        })?;
        let producer_report = run_firewall_producer_contract(
            &FirewallProducerContractDeps {
                call_deps: producer_call_deps,
            },
            FirewallProducerContractParams {
                identifier,
                samples_per_form: params.samples_per_form,
                rng_seed: params.rng_seed,
                verify_settled_resume_by_key: true,
            },
            FirewallProducerContractPayload {
                regression_cases: payload.producer_regressions,
            },
        )
        .await
        .map_err(|err| FirewallPortContractError::ProducerBaseline(Box::new(err)))?;

        let consumer_subject = prepare_subject(
            deps,
            baseline_check,
            FirewallSubstituteState::Healthy,
            params.initial_unix_millis,
        )
        .await?;
        let consumer_call_deps = FirewallCallDeps::try_new(FirewallCallDepsConstructorParams {
            members: BTreeMap::from([(identifier, consumer_subject.registered_member)]),
        })
        .map_err(|err| {
            FirewallPortContractError::CheckFailed(Box::new(FirewallPortContractFailureDetail {
                check: baseline_check,
                diagnostic: format!("failed to construct consumer FirewallCallDeps: {err}"),
            }))
        })?;
        let consumer_report = run_firewall_consumer_contract(
            &FirewallConsumerContractDeps {
                call_deps: consumer_call_deps,
            },
            FirewallConsumerContractParams {
                identifier,
                samples_per_form: params.samples_per_form,
                rng_seed: params.rng_seed,
            },
            FirewallConsumerContractPayload {
                regression_cases: payload.consumer_regressions,
            },
        )
        .await
        .map_err(|err| FirewallPortContractError::ConsumerBaseline(Box::new(err)))?;

        let mut verified_stateful_transitions = 0_u32;
        verified_stateful_transitions = verified_stateful_transitions
            .saturating_add(check_compensable_lifecycle_and_rollback(deps, params).await?);
        verified_stateful_transitions = verified_stateful_transitions
            .saturating_add(check_resumable_and_port_mapping_fallback(deps, params).await?);
        verified_stateful_transitions = verified_stateful_transitions
            .saturating_add(check_privilege_and_consent_refusal_recovery(deps, params).await?);
        verified_stateful_transitions = verified_stateful_transitions
            .saturating_add(check_monotonic_fencing_and_superseded_rejection(deps, params).await?);
        verified_stateful_transitions = verified_stateful_transitions
            .saturating_add(check_lapsed_lease_reconcile_paths(deps, params).await?);

        let verified_check_count =
            u16::try_from(FirewallPortContractCheck::ALL.len()).unwrap_or(6_u16);
        let verified_producer_invocations = producer_report
            .replayed_regression_cases
            .saturating_add(producer_report.verified_fresh_invocations)
            .saturating_add(producer_report.verified_resume_replays);
        let verified_consumer_cases = consumer_report
            .replayed_regression_cases
            .saturating_add(consumer_report.verified_accepted_cases)
            .saturating_add(consumer_report.verified_unaccepted_descriptor_refusals)
            .saturating_add(consumer_report.verified_boundary_probes)
            .saturating_add(consumer_report.verified_malformed_value_refusals);

        Ok(FirewallPortContractSuccessReturn {
            identifier,
            verified_check_count,
            verified_producer_invocations,
            verified_consumer_cases,
            verified_stateful_transitions,
        })
    })
}
