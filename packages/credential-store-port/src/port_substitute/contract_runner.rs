//! Reusable `Send`-future port-contract runner [`run_credential_store_port_contract`] orchestrating all eight [`CredentialStorePortContractCheck`] checks for [`super`].

use boundary_wrappers::idempotency_primitives::MIN_ISSUED_AT_UNIX_MILLIS;

use crate::call::{
    CredentialStoreConsumerContractParams, CredentialStoreConsumerContractPayload,
    CredentialStoreProducerContractParams, CredentialStoreProducerContractPayload,
    run_credential_store_consumer_contract, run_credential_store_producer_contract,
};

use super::contract_checks_fencing::check_non_secret_slot_inspection_and_fencing_enforcement;
use super::contract_checks_lifecycle::check_provisional_write_finalize_load_and_compensate_lifecycle;
use super::contract_checks_observed_escalation::check_observed_conflict_data_only_settlement_and_fencing_escalation;
use super::contract_checks_recovery::{
    check_lapsed_lease_reconcile_reexecute_and_observed_applied,
    check_live_lease_conflict_key_payload_mismatch_and_pre_effect_recovery,
};
use super::contract_checks_rotation_and_fence::check_distinct_slot_rotation_rollback_and_verified_retirement;
use super::contract_checks_scope::check_holder_scope_confinement_and_principal_isolation;
use super::contract_helpers::{call_deps_for_subject, make_chacha_runner, prepare_subject};
use super::interface::{
    CredentialStorePortContractCheck, CredentialStorePortContractError,
    CredentialStorePortContractFn, CredentialStorePortContractFuture,
    CredentialStorePortContractReport, CredentialStorePortContractReturn,
    CredentialStorePortContractRunnerDeps, CredentialStorePortContractRunnerParams,
    CredentialStorePortContractRunnerPayload, MAX_PORT_CONTRACT_SAMPLE_COUNT,
    MIN_PORT_CONTRACT_SAMPLE_COUNT,
};

async fn execute_port_contract(
    deps: &CredentialStorePortContractRunnerDeps,
    params: CredentialStorePortContractRunnerParams,
    payload: CredentialStorePortContractRunnerPayload,
) -> CredentialStorePortContractReturn {
    if params.sample_count_per_form < MIN_PORT_CONTRACT_SAMPLE_COUNT
        || params.sample_count_per_form > MAX_PORT_CONTRACT_SAMPLE_COUNT
    {
        return Err(CredentialStorePortContractError::SampleCountOutOfBounds {
            sample_count_per_form: params.sample_count_per_form,
            min_samples: MIN_PORT_CONTRACT_SAMPLE_COUNT,
            max_samples: MAX_PORT_CONTRACT_SAMPLE_COUNT,
        });
    }
    if params.initial_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS {
        return Err(CredentialStorePortContractError::ZeroInitialTimestamp);
    }

    // Check 1: ProducerAndConsumerBaselineConformance
    let baseline_check = CredentialStorePortContractCheck::ProducerAndConsumerBaselineConformance;
    let producer_subject = prepare_subject(deps, baseline_check, params.initial_unix_millis, None)?;
    let member_identifier = producer_subject.declaration.identifier();
    let producer_deps = call_deps_for_subject(&producer_subject);
    let producer_report = run_credential_store_producer_contract(
        &producer_deps,
        CredentialStoreProducerContractParams {
            declaration: producer_subject.declaration,
            sample_count_per_form: params.sample_count_per_form,
        },
        CredentialStoreProducerContractPayload {
            deterministic_seed: payload.deterministic_seed,
            pre_seeded_active_slots: producer_subject.pre_seeded_active_slots,
        },
    )
    .await
    .map_err(|err| CredentialStorePortContractError::ProducerBaseline(Box::new(err)))?;

    let consumer_subject = prepare_subject(deps, baseline_check, params.initial_unix_millis, None)?;
    let consumer_deps = call_deps_for_subject(&consumer_subject);
    let consumer_report = run_credential_store_consumer_contract(
        &consumer_deps,
        CredentialStoreConsumerContractParams {
            declaration: consumer_subject.declaration,
            sample_count_per_form: params.sample_count_per_form,
        },
        CredentialStoreConsumerContractPayload {
            deterministic_seed: payload.deterministic_seed,
            pre_seeded_active_slots: consumer_subject.pre_seeded_active_slots,
        },
    )
    .await
    .map_err(|err| CredentialStorePortContractError::ConsumerBaseline(Box::new(err)))?;

    let mut cases_verified = producer_report
        .cases_verified
        .saturating_add(consumer_report.cases_verified);
    let mut runner = make_chacha_runner(&payload.deterministic_seed);

    // Checks 2..=8
    cases_verified = cases_verified.saturating_add(
        check_holder_scope_confinement_and_principal_isolation(deps, params, &mut runner).await?,
    );
    cases_verified = cases_verified.saturating_add(
        check_provisional_write_finalize_load_and_compensate_lifecycle(deps, params, &mut runner)
            .await?,
    );
    cases_verified = cases_verified.saturating_add(
        check_distinct_slot_rotation_rollback_and_verified_retirement(deps, params, &mut runner)
            .await?,
    );
    cases_verified = cases_verified.saturating_add(
        check_non_secret_slot_inspection_and_fencing_enforcement(deps, params, &mut runner).await?,
    );
    cases_verified = cases_verified.saturating_add(
        check_live_lease_conflict_key_payload_mismatch_and_pre_effect_recovery(
            deps,
            params,
            &mut runner,
        )
        .await?,
    );
    cases_verified = cases_verified.saturating_add(
        check_lapsed_lease_reconcile_reexecute_and_observed_applied(deps, params, &mut runner)
            .await?,
    );
    cases_verified = cases_verified.saturating_add(
        check_observed_conflict_data_only_settlement_and_fencing_escalation(
            deps,
            params,
            &mut runner,
        )
        .await?,
    );

    let verified_check_count =
        u16::try_from(CredentialStorePortContractCheck::ALL.len()).unwrap_or(8_u16);
    Ok(CredentialStorePortContractReport {
        member_identifier,
        verified_check_count,
        cases_verified,
    })
}

/// Reusable non-blocking `Send`-future port-contract runner verifying all eight [`CredentialStorePortContractCheck`] suites against any [`super::ICredentialStorePortContractSubjectFactory`] subject (`IW-04`, `CR-07`, `XA-03`).
///
/// # Examples
///
/// ```
/// // Covers: IW-04@v2, CR-07@v2, XA-03@v2, BRANCH-PORT-CONTRACT-ALL-CHECKS-PASS
/// // Contract: run_credential_store_port_contract verifies all eight CredentialStorePortContractCheck suites against CredentialStoreSubstituteSubjectFactory and returns verified_check_count == 8.
/// // Arrange: validated CredentialStoreSubstituteSubjectFactory wrapped in CredentialStorePortContractRunnerDeps with deterministic sample_count_per_form == 1.
/// // Act: invoke run_credential_store_port_contract and poll the returned Send future to completion.
/// // Assert: returns Ok with member_identifier == MacosKeychain, verified_check_count == 8, and cases_verified >= 8.
/// use std::sync::Arc;
/// use std::task::{Context, Poll, Waker};
///
/// use credential_store_port::declaration::CredentialStoreIdentifier;
/// use credential_store_port::port_substitute::{
///     CredentialStorePortContractRunnerDepsOverrides,
///     CredentialStorePortContractRunnerParamsOverrides,
///     CredentialStorePortContractRunnerPayloadOverrides,
///     build_credential_store_port_contract_runner_deps,
///     build_credential_store_port_contract_runner_params,
///     build_credential_store_port_contract_runner_payload,
///     build_credential_store_substitute_subject_factory,
///     run_credential_store_port_contract,
/// };
///
/// // Arrange
/// let factory = Arc::new(build_credential_store_substitute_subject_factory(
///     Default::default(),
/// ));
/// let deps = build_credential_store_port_contract_runner_deps(
///     factory,
///     CredentialStorePortContractRunnerDepsOverrides {},
/// );
/// let params = build_credential_store_port_contract_runner_params(
///     CredentialStorePortContractRunnerParamsOverrides {
///         sample_count_per_form: Some(1),
///         ..Default::default()
///     },
/// );
/// let payload = build_credential_store_port_contract_runner_payload(
///     CredentialStorePortContractRunnerPayloadOverrides::default(),
/// );
///
/// // Act
/// let mut fut = run_credential_store_port_contract(&deps, params, payload);
/// let mut cx = Context::from_waker(Waker::noop());
/// let report = match fut.as_mut().poll(&mut cx) {
///     Poll::Ready(res) => res?,
///     Poll::Pending => return Err("ready port-contract future unexpectedly pending".into()),
/// };
///
/// // Assert
/// assert_eq!(report.member_identifier, CredentialStoreIdentifier::MacosKeychain);
/// assert_eq!(report.verified_check_count, 8);
/// assert!(report.cases_verified >= 8);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn run_credential_store_port_contract<'a>(
    deps: &'a CredentialStorePortContractRunnerDeps,
    params: CredentialStorePortContractRunnerParams,
    payload: CredentialStorePortContractRunnerPayload,
) -> CredentialStorePortContractFuture<'a> {
    let _signature_check: CredentialStorePortContractFn = run_credential_store_port_contract;
    Box::pin(execute_port_contract(deps, params, payload))
}
