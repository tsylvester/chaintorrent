//! Reusable four-slot port-contract runner [`run_cas_port_contract`] orchestrating all seven [`super::CasPortContractCheck`] suites across [`super::ICasPortContractSubjectFactory`] subjects.

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::MIN_ISSUED_AT_UNIX_MILLIS;
use idempotency_store_port::declaration::{MAX_LEASE_DURATION_MILLIS, MIN_LEASE_DURATION_MILLIS};

use crate::call::{
    CasConsumerContractDeps, CasConsumerContractParams, CasConsumerContractPayload,
    CasProducerContractDeps, CasProducerContractParams, CasProducerContractPayload,
    run_cas_consumer_contract, run_cas_producer_contract,
};

use super::contract_checks_core::{
    check_atomic_verified_commit_and_compensable_visibility,
    check_offline_local_hit_and_cross_project_reuse,
    check_zero_symlink_rejection_and_single_use_recovery,
};
use super::contract_checks_policy::{
    check_key_idempotency_fencing_and_payload_mismatch,
    check_quota_refusal_lru_eviction_and_non_reauthorizable_warnings,
};
use super::contract_checks_reconcile::check_lapsed_lease_reconciliation_and_custody_settlement;
use super::contract_helpers::{call_deps_from_subject, prepare_subject};
use super::interface::{
    CasPortContractCheck, CasPortContractReport, CasPortContractRunnerDeps,
    CasPortContractRunnerParams, CasPortContractRunnerPayload, CasPortContractRunnerReturn,
    CasPortContractSubjectScenario, CasPortContractViolation, RunCasPortContractFn,
};

/// Runs all seven closed [`CasPortContractCheck`] suites across deterministic boundary workflows, seeded `proptest` samples, and lapsed-lease `reconcile_cas` verification against any [`super::ICasPortContractSubjectFactory`] subject (`PR-04`, `PR-05`, `PR-06`, `XA-03`).
///
/// # Examples
///
/// ```
/// // Covers: PR-04@v3, PR-05@v3, PR-06@v3, XA-03@v3, BRANCH-PORT-CONTRACT-ALL-CHECKS-PASS
/// // Contract: run_cas_port_contract verifies all seven CasPortContractCheck suites against CasSubstituteSubjectFactory and returns verified_check_count == 7.
/// // Arrange: validated CasSubstituteSubjectFactory wrapped in CasPortContractRunnerDeps, deterministic runner params with seeded_cases == 1, and full verified tarball corpus.
/// // Act: call run_cas_port_contract(&deps, params, payload).
/// // Assert: returns Ok with member_identifier == Filesystem, verified_check_count == 7, and verified_case_count >= 20.
/// use std::sync::Arc;
///
/// use cas_port::declaration::CasIdentifier;
/// use cas_port::port_substitute::{
///     CasPortContractRunnerDepsOverrides, CasPortContractRunnerParamsOverrides,
///     build_cas_port_contract_runner_deps, build_cas_port_contract_runner_params,
///     build_cas_port_contract_runner_payload, build_cas_substitute_subject_factory,
///     run_cas_port_contract,
/// };
///
/// // Arrange
/// let factory = Arc::new(build_cas_substitute_subject_factory(Default::default()));
/// let deps = build_cas_port_contract_runner_deps(factory, CasPortContractRunnerDepsOverrides);
/// let params = build_cas_port_contract_runner_params(CasPortContractRunnerParamsOverrides {
///     seeded_cases: Some(1),
///     ..Default::default()
/// });
/// let payload = build_cas_port_contract_runner_payload(Default::default());
///
/// // Act
/// let report = run_cas_port_contract(&deps, params, payload)?;
///
/// // Assert
/// assert_eq!(report.member_identifier, CasIdentifier::Filesystem);
/// assert_eq!(report.verified_check_count, 7);
/// assert!(report.verified_case_count >= 20);
/// # Ok::<(), cas_port::port_substitute::CasPortContractViolation>(())
/// ```
pub fn run_cas_port_contract(
    deps: &CasPortContractRunnerDeps,
    params: CasPortContractRunnerParams,
    payload: CasPortContractRunnerPayload,
) -> CasPortContractRunnerReturn {
    let _signature_check: RunCasPortContractFn = run_cas_port_contract;
    if params.seeded_cases == 0 {
        return Err(CasPortContractViolation::ZeroSeededCasesConfigured);
    }
    if params.initial_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS {
        return Err(CasPortContractViolation::ZeroInitialTimestampConfigured);
    }
    if !(MIN_LEASE_DURATION_MILLIS..=MAX_LEASE_DURATION_MILLIS)
        .contains(&params.lease_duration_millis)
    {
        return Err(CasPortContractViolation::LeaseDurationConfiguration {
            requested_millis: params.lease_duration_millis,
            min_millis: MIN_LEASE_DURATION_MILLIS,
            max_millis: MAX_LEASE_DURATION_MILLIS,
        });
    }
    if payload.verified_tarball_fixtures.is_empty() {
        return Err(CasPortContractViolation::EmptyVerifiedTarballFixtures);
    }

    let baseline_check = CasPortContractCheck::BaselineProducerAndConsumerContracts;
    let producer_subject = prepare_subject(
        deps,
        params,
        baseline_check,
        CasPortContractSubjectScenario::Healthy,
    )?;
    let declaration = producer_subject.call_member.declaration.clone();
    let member_identifier = declaration.identifier();

    for root_form in declaration.accepted_root_forms() {
        let codec_kind = root_form.codec_kind();
        let has_codec = payload
            .verified_tarball_fixtures
            .iter()
            .any(|f| f.codec_kind == codec_kind);
        if !has_codec {
            return Err(CasPortContractViolation::MissingAcceptedCodecFixture { codec_kind });
        }
    }
    let distinct_roots: BTreeSet<_> = payload
        .verified_tarball_fixtures
        .iter()
        .map(|f| f.verified_root)
        .collect();
    if distinct_roots.len() < 2 {
        let first_codec = declaration
            .accepted_root_forms()
            .iter()
            .next()
            .copied()
            .map_or(
                protocol_products::merkle_commitment::MerkleCodecKind::FieldFrame,
                crate::declaration::CasRootFormDescriptor::codec_kind,
            );
        return Err(CasPortContractViolation::MissingAcceptedCodecFixture {
            codec_kind: first_codec,
        });
    }

    let mut total_cases = 0_u64;

    let (prod_id, prod_call_deps) = call_deps_from_subject(producer_subject);
    let prod_out = run_cas_producer_contract(
        &CasProducerContractDeps {
            call_deps: &prod_call_deps,
        },
        CasProducerContractParams {
            identifier: prod_id,
            seeded_cases: params.seeded_cases,
            seed: params.seed,
        },
        CasProducerContractPayload {
            verified_tarball_fixtures: payload.verified_tarball_fixtures.clone(),
            regression_cases: payload.producer_regressions,
        },
    )
    .map_err(|err| CasPortContractViolation::ProducerBaseline(Box::new(err)))?;
    total_cases = total_cases.saturating_add(prod_out.cases_verified);

    let consumer_subject = prepare_subject(
        deps,
        params,
        baseline_check,
        CasPortContractSubjectScenario::Healthy,
    )?;
    let (cons_id, cons_call_deps) = call_deps_from_subject(consumer_subject);
    let cons_out = run_cas_consumer_contract(
        &CasConsumerContractDeps {
            call_deps: &cons_call_deps,
        },
        CasConsumerContractParams {
            identifier: cons_id,
            seeded_cases: params.seeded_cases,
            seed: params.seed,
        },
        CasConsumerContractPayload {
            verified_tarball_fixtures: payload.verified_tarball_fixtures.clone(),
            regression_cases: payload.consumer_regressions,
        },
    )
    .map_err(|err| CasPortContractViolation::ConsumerBaseline(Box::new(err)))?;
    total_cases = total_cases.saturating_add(cons_out.cases_verified);

    total_cases =
        total_cases.saturating_add(check_atomic_verified_commit_and_compensable_visibility(
            deps,
            params,
            &payload.verified_tarball_fixtures,
        )?);
    total_cases = total_cases.saturating_add(check_zero_symlink_rejection_and_single_use_recovery(
        deps,
        params,
        &payload.verified_tarball_fixtures,
    )?);
    total_cases = total_cases.saturating_add(check_offline_local_hit_and_cross_project_reuse(
        deps,
        params,
        &payload.verified_tarball_fixtures,
    )?);
    total_cases = total_cases.saturating_add(
        check_quota_refusal_lru_eviction_and_non_reauthorizable_warnings(
            deps,
            params,
            &payload.verified_tarball_fixtures,
        )?,
    );
    total_cases = total_cases.saturating_add(check_key_idempotency_fencing_and_payload_mismatch(
        deps,
        params,
        &payload.verified_tarball_fixtures,
    )?);
    total_cases =
        total_cases.saturating_add(check_lapsed_lease_reconciliation_and_custody_settlement(
            deps,
            params,
            &payload.verified_tarball_fixtures,
        )?);

    let verified_check_count = u16::try_from(CasPortContractCheck::ALL.len()).unwrap_or(7_u16);
    Ok(CasPortContractReport {
        member_identifier,
        verified_check_count,
        verified_case_count: total_cases,
    })
}
