//! Reusable port-contract runner [`run_idempotency_store_port_contract`] and baseline `crate::call` bridge for [`super`].

use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::MIN_ISSUED_AT_UNIX_MILLIS;

use crate::call::{
    IIdempotencyStoreContractSubjectFactory, IdempotencyStoreContractRunnerDeps,
    IdempotencyStoreContractRunnerParams, IdempotencyStoreContractRunnerPayload,
    PrepareRegisteredMemberParams, PrepareRegisteredMemberPayload, PrepareRegisteredMemberReturn,
    run_idempotency_store_consumer_contract, run_idempotency_store_producer_contract,
};

use super::contract_checks_fencing::{
    check_holder_namespace_isolation_and_confinement,
    check_key_payload_mismatch_and_single_use_recovery,
    check_lapsed_custody_reclamation_and_crash_retry,
    check_monotonic_fencing_and_live_lease_conflict, check_superseded_and_ahead_fencing_rejection,
};
use super::contract_checks_maintenance::{
    check_bounded_lapsed_record_scans_and_filtered_pagination,
    check_settled_only_retention_purge_and_escalation_preservation,
};
use super::contract_checks_settlement::{
    check_claim_once_output_custody_and_at_rest_erasure,
    check_data_only_observed_settlement_and_replayed_failure,
};
use super::interface::{
    IdempotencyStorePortContractCheck, IdempotencyStorePortContractReport,
    IdempotencyStorePortContractRunnerDeps, IdempotencyStorePortContractRunnerParams,
    IdempotencyStorePortContractRunnerPayload, IdempotencyStorePortContractRunnerReturn,
    IdempotencyStorePortContractViolation, PreparePortContractSubjectParams,
    PreparePortContractSubjectPayload, SharedIdempotencyStorePortContractSubjectFactory,
};

struct PortToCallSubjectBridge {
    inner: SharedIdempotencyStorePortContractSubjectFactory,
    initial_unix_millis: u64,
}

impl IIdempotencyStoreContractSubjectFactory for PortToCallSubjectBridge {
    fn prepare_registered_member(
        &self,
        _params: PrepareRegisteredMemberParams,
        _payload: PrepareRegisteredMemberPayload,
    ) -> PrepareRegisteredMemberReturn {
        let prepared = self.inner.prepare_port_contract_subject(
            PreparePortContractSubjectParams {
                initial_unix_millis: self.initial_unix_millis,
                confined_namespace: None,
            },
            PreparePortContractSubjectPayload,
        )?;
        Ok(prepared.registered_member)
    }
}

/// Runs all ten closed [`IdempotencyStorePortContractCheck`] checks across deterministic fixtures and seeded `proptest` samples against any [`super::IIdempotencyStorePortContractSubjectFactory`] subject.
///
/// # Examples
///
/// ```
/// // Covers: XA-03@v2, BRANCH-PORT-CONTRACT-ALL-CHECKS-PASS@v2
/// // Contract: run_idempotency_store_port_contract verifies all ten IdempotencyStorePortContractCheck suites against IdempotencyStoreSubstituteSubjectFactory and returns verified_check_count == 10.
/// // Arrange: validated IdempotencyStoreSubstituteSubjectFactory wrapped in IdempotencyStorePortContractRunnerDeps and deterministic runner params.
/// // Act: invoke run_idempotency_store_port_contract.
/// // Assert: returns Ok with member_identifier == Redb, verified_check_count == 10, and verified_case_count >= 10.
/// use std::sync::Arc;
///
/// use idempotency_store_port::declaration::IdempotencyStoreIdentifier;
/// use idempotency_store_port::port_substitute::{
///     IdempotencyStorePortContractRunnerDepsOverrides,
///     IdempotencyStorePortContractRunnerParamsOverrides,
///     IdempotencyStorePortContractRunnerPayloadOverrides,
///     build_idempotency_store_port_contract_runner_deps,
///     build_idempotency_store_port_contract_runner_params,
///     build_idempotency_store_port_contract_runner_payload,
///     build_idempotency_store_substitute_subject_factory,
///     run_idempotency_store_port_contract,
/// };
///
/// // Arrange
/// let factory = Arc::new(build_idempotency_store_substitute_subject_factory(
///     Default::default(),
/// ));
/// let deps = build_idempotency_store_port_contract_runner_deps(
///     factory,
///     IdempotencyStorePortContractRunnerDepsOverrides,
/// );
/// let params = build_idempotency_store_port_contract_runner_params(
///     IdempotencyStorePortContractRunnerParamsOverrides {
///         generated_cases_per_operation: Some(1),
///         ..Default::default()
///     },
/// );
/// let payload = build_idempotency_store_port_contract_runner_payload(
///     IdempotencyStorePortContractRunnerPayloadOverrides,
/// );
///
/// // Act
/// let report = run_idempotency_store_port_contract(&deps, params, payload)?;
///
/// // Assert
/// assert_eq!(report.member_identifier, IdempotencyStoreIdentifier::Redb);
/// assert_eq!(report.verified_check_count, 10);
/// assert!(report.verified_case_count >= 10);
/// # Ok::<(), idempotency_store_port::port_substitute::IdempotencyStorePortContractViolation>(())
/// ```
pub fn run_idempotency_store_port_contract(
    deps: &IdempotencyStorePortContractRunnerDeps,
    params: IdempotencyStorePortContractRunnerParams,
    _payload: IdempotencyStorePortContractRunnerPayload,
) -> IdempotencyStorePortContractRunnerReturn {
    if params.generated_cases_per_operation == 0 {
        return Err(IdempotencyStorePortContractViolation::ZeroGeneratedCasesConfigured);
    }
    if params.initial_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS {
        return Err(IdempotencyStorePortContractViolation::ZeroInitialTimestampConfigured);
    }

    let bridge = Arc::new(PortToCallSubjectBridge {
        inner: Arc::clone(&deps.subject_factory),
        initial_unix_millis: params.initial_unix_millis,
    });
    let call_runner_deps = IdempotencyStoreContractRunnerDeps {
        subject_factory: bridge,
    };
    let call_runner_params = IdempotencyStoreContractRunnerParams {
        seed: params.seed,
        generated_cases_per_operation: params.generated_cases_per_operation,
    };

    let producer_report = run_idempotency_store_producer_contract(
        &call_runner_deps,
        call_runner_params,
        IdempotencyStoreContractRunnerPayload,
    )
    .map_err(|v| IdempotencyStorePortContractViolation::BaselineCallContract(Box::new(v)))?;
    let consumer_report = run_idempotency_store_consumer_contract(
        &call_runner_deps,
        call_runner_params,
        IdempotencyStoreContractRunnerPayload,
    )
    .map_err(|v| IdempotencyStorePortContractViolation::BaselineCallContract(Box::new(v)))?;

    let mut total_cases = producer_report
        .verified_case_count
        .saturating_add(consumer_report.verified_case_count);

    total_cases = total_cases.saturating_add(check_holder_namespace_isolation_and_confinement(
        deps, params,
    )?);
    total_cases = total_cases.saturating_add(check_monotonic_fencing_and_live_lease_conflict(
        deps, params,
    )?);
    total_cases =
        total_cases.saturating_add(check_superseded_and_ahead_fencing_rejection(deps, params)?);
    total_cases = total_cases.saturating_add(check_lapsed_custody_reclamation_and_crash_retry(
        deps, params,
    )?);
    total_cases = total_cases.saturating_add(check_key_payload_mismatch_and_single_use_recovery(
        deps, params,
    )?);
    total_cases = total_cases.saturating_add(check_claim_once_output_custody_and_at_rest_erasure(
        deps, params,
    )?);
    total_cases = total_cases.saturating_add(
        check_data_only_observed_settlement_and_replayed_failure(deps, params)?,
    );
    total_cases = total_cases.saturating_add(
        check_bounded_lapsed_record_scans_and_filtered_pagination(deps, params)?,
    );
    total_cases = total_cases.saturating_add(
        check_settled_only_retention_purge_and_escalation_preservation(deps, params)?,
    );

    let verified_check_count =
        u16::try_from(IdempotencyStorePortContractCheck::ALL.len()).unwrap_or(10_u16);
    Ok(IdempotencyStorePortContractReport {
        member_identifier: producer_report.member_identifier,
        verified_check_count,
        verified_case_count: total_cases,
    })
}
