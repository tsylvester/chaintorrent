//! Reusable four-slot port-contract runner [`run_ingest_port_contract`] executed against [`super::InMemoryIngestPortSubstitute`] and concrete adapters (`FF-01`, `PC-02`, `LC08`, `S30`).

use std::collections::BTreeSet;
use std::sync::Arc;

use crate::call::{
    IngestConsumerContractDeps, IngestConsumerContractParams, IngestConsumerContractPayload,
    IngestProducerContractDeps, IngestProducerContractParams, IngestProducerContractPayload,
    run_ingest_consumer_contract, run_ingest_producer_contract,
};

use super::contract_scenarios::{
    ScenarioRunState, run_attestation_escrow_and_opaque_scenarios, run_call_and_tarball_scenarios,
};
use super::contract_verify::validate_and_encode_fixtures;
use super::interface::{
    IngestPortContractCheck, IngestPortContractDeps, IngestPortContractError,
    IngestPortContractFuture, IngestPortContractParams, IngestPortContractPayload,
    IngestPortContractSuccess,
};

/// Reusable `test-support` four-slot port-contract runner verifying producer, consumer, `call_ingest`, tarball, attestation, `PC-02` escrow, and upstream fault scenarios against any [`crate::port::IIngestPort`] implementation (`FF-01`, `PC-02`, `LC08`, `S30`).
///
/// # Examples
///
/// ```
/// // Covers: FF-01, PC-02, LC08, S30, BRANCH-PORT-CONTRACT-MISSING-FAULT-MEMBER-OR-CORPUS
/// // Contract: run_ingest_port_contract coerces to RunIngestPortContractFn and fails closed when deps.fault_members omits any IngestUpstreamFaultScenario.
/// // Arrange: operational InMemoryIngestPortSubstitute with an empty fault_members map.
/// // Act: poll run_ingest_port_contract via a noop waker.
/// // Assert: returns Err(MissingFaultScenarioMember { scenario: TransientRecoveryWithinBudget }).
/// use std::collections::BTreeMap;
/// use std::future::Future;
/// use std::sync::Arc;
/// use std::task::{Context, Poll, Waker};
/// use ingest_port::port::IIngestPort;
/// use ingest_port::port_substitute::{
///     InMemoryIngestPortSubstituteConstructorParamsOverrides, IngestPortContractDepsOverrides,
///     IngestPortContractError, IngestPortContractParamsOverrides,
///     IngestPortContractPayloadOverrides, IngestUpstreamFaultScenario, RunIngestPortContractFn,
///     build_in_memory_ingest_port_substitute, build_ingest_port_contract_deps,
///     build_ingest_port_contract_params, build_ingest_port_contract_payload,
///     run_ingest_port_contract,
/// };
///
/// // Arrange
/// let runner: RunIngestPortContractFn = run_ingest_port_contract;
/// let operational: Arc<dyn IIngestPort> = Arc::new(build_in_memory_ingest_port_substitute(
///     InMemoryIngestPortSubstituteConstructorParamsOverrides::default(),
/// ));
/// let deps = build_ingest_port_contract_deps(
///     operational,
///     BTreeMap::new(),
///     IngestPortContractDepsOverrides::default(),
/// );
/// let params = build_ingest_port_contract_params(IngestPortContractParamsOverrides::default());
/// let payload = build_ingest_port_contract_payload(IngestPortContractPayloadOverrides::default());
///
/// // Act
/// let mut fut = runner(&deps, params, payload);
/// let mut cx = Context::from_waker(Waker::noop());
/// let poll_res = fut.as_mut().poll(&mut cx);
///
/// // Assert
/// assert_eq!(
///     poll_res,
///     Poll::Ready(Err(IngestPortContractError::MissingFaultScenarioMember {
///         scenario: IngestUpstreamFaultScenario::TransientRecoveryWithinBudget,
///     }))
/// );
/// ```
pub fn run_ingest_port_contract<'a>(
    deps: &'a IngestPortContractDeps,
    params: IngestPortContractParams,
    payload: IngestPortContractPayload,
) -> IngestPortContractFuture<'a> {
    Box::pin(async move {
        let fixtures = validate_and_encode_fixtures(deps, &params.declaration, &payload)?;

        // 1. ProducerAndConsumerContracts
        let producer_deps = IngestProducerContractDeps {
            member: Arc::clone(&deps.operational_member),
        };
        let producer_ok = run_ingest_producer_contract(
            &producer_deps,
            IngestProducerContractParams {
                declaration: params.declaration.clone(),
                cases_per_form: params.cases_per_form,
                proptest_seed: params.proptest_seed,
            },
            IngestProducerContractPayload {
                corpus: payload.corpus.clone(),
            },
        )
        .await
        .map_err(IngestPortContractError::ProducerContract)?;

        let consumer_deps = IngestConsumerContractDeps {
            member: Arc::clone(&deps.operational_member),
        };
        let consumer_ok = run_ingest_consumer_contract(
            &consumer_deps,
            IngestConsumerContractParams {
                declaration: params.declaration.clone(),
                malformed_cases_per_form: params.malformed_cases_per_form,
                proptest_seed: params.proptest_seed,
            },
            IngestConsumerContractPayload {
                corpus: payload.corpus.clone(),
                persisted_regressions: payload.persisted_regressions.clone(),
            },
        )
        .await
        .map_err(IngestPortContractError::ConsumerContract)?;

        let mut ctx = ScenarioRunState {
            deps,
            declaration: &params.declaration,
            payload: &payload,
            key: payload.corpus.stage_execution_key,
            fixtures: &fixtures,
            scenario_cases_verified: 0,
            verified_checks: BTreeSet::from([
                IngestPortContractCheck::ProducerAndConsumerContracts,
            ]),
        };

        run_call_and_tarball_scenarios(&mut ctx).await?;
        run_attestation_escrow_and_opaque_scenarios(&mut ctx).await?;

        Ok(IngestPortContractSuccess {
            producer_cases_verified: producer_ok.cases_verified,
            consumer_accepted_cases_verified: consumer_ok.accepted_cases_verified,
            consumer_refusal_cases_verified: consumer_ok.refusal_cases_verified,
            scenario_cases_verified: ctx.scenario_cases_verified,
            verified_checks: ctx.verified_checks,
        })
    })
}
