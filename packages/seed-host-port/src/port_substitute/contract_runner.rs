//! Standalone four-slot reusable port-contract runner [`run_seed_host_port_contract`] executing all seven [`super::SeedHostPortContractCheck`] checks across [`super::SeedHostPortSubstitute`] and concrete/adapter implementations.

use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::MIN_ISSUED_AT_UNIX_MILLIS;

use crate::call::{
    SeedHostConsumerContractPayload, SeedHostContractRunnerDeps, SeedHostContractRunnerParams,
    SeedHostProducerContractPayload, run_seed_host_consumer_contract,
    run_seed_host_producer_contract,
};

use super::contract_checks_challenge_and_lease::{
    ChallengeAndLeaseContext, check_fencing_live_lease_and_mismatch,
    check_lapsed_lease_reconciliation, check_option_c1_custody_challenges,
};
use super::contract_checks_custody::{
    CustodyCheckContext, check_multi_homed_and_monotonic_retention,
    check_voluntary_lru_and_over_quota,
};
use super::contract_checks_saga::check_compensable_saga_and_archive_parity;
use super::contract_helpers::{
    SubjectFactoryHarnessAdapter, pick_declaration_defaults, pregenerate_contract_samples,
};
use super::interface::{
    ReadPortSubjectDeclarationParams, ReadPortSubjectDeclarationPayload, SeedHostPortContractCheck,
    SeedHostPortContractError, SeedHostPortContractFuture, SeedHostPortContractPayload,
    SeedHostPortContractReport, SeedHostPortContractRunnerDeps, SeedHostPortContractRunnerParams,
};

/// Executes all seven [`SeedHostPortContractCheck::ALL`] checks against the injected [`super::ISeedHostPortContractSubjectFactory`] over `call_seed_host`, `ISeedHostPort::invoke`, and `reconcile_seed_host` (`SW-04`, `SW-05`).
///
/// # Examples
///
/// ```
/// // Covers: SW-04@v3, SW-05@v3, BRANCH-PORT-CONTRACT-INVALID-RUNNER-PARAMS, BRANCH-PORT-CONTRACT-ALL-CHECKS-VERIFIED
/// // Contract: run_seed_host_port_contract rejects zero initial_unix_millis and verifies all seven port-contract checks against a SeedHostSubstituteHarness.
/// // Arrange: a default SeedHostSubstituteHarness wrapped in SeedHostPortContractRunnerDeps and valid 1-case runner parameters.
/// // Act: invoke run_seed_host_port_contract once with initial_unix_millis 0 and once with valid parameters, polling each future.
/// // Assert: zero timestamp returns Err(ZeroInitialTimestamp) and valid parameters return Ok(report) with verified_check_count == 7.
/// use std::collections::BTreeSet;
/// use std::pin::Pin;
/// use std::sync::Arc;
/// use std::task::{Context, Poll, Waker};
///
/// use seed_host_port::call::SeedHostContractEntryMode;
/// use seed_host_port::declaration::SeedHostIdentifier;
/// use seed_host_port::port_substitute::{
///     SeedHostPortContractError, SeedHostPortContractPayloadOverrides,
///     SeedHostPortContractRunnerDepsOverrides, SeedHostPortContractRunnerParamsOverrides,
///     build_seed_host_port_contract_payload, build_seed_host_port_contract_runner_deps,
///     build_seed_host_port_contract_runner_params, build_seed_host_substitute_harness,
///     run_seed_host_port_contract,
/// };
///
/// // Arrange
/// let harness = build_seed_host_substitute_harness(Default::default());
/// let deps = build_seed_host_port_contract_runner_deps(
///     Arc::new(harness),
///     SeedHostPortContractRunnerDepsOverrides,
/// );
/// let payload = build_seed_host_port_contract_payload(SeedHostPortContractPayloadOverrides::default());
/// let zero_params = build_seed_host_port_contract_runner_params(
///     SeedHostPortContractRunnerParamsOverrides {
///         initial_unix_millis: Some(0),
///         ..Default::default()
///     },
/// );
/// let valid_params = build_seed_host_port_contract_runner_params(
///     SeedHostPortContractRunnerParamsOverrides {
///         entry_modes: Some(BTreeSet::from([SeedHostContractEntryMode::FamilyCall])),
///         proptest_cases: Some(1),
///         ..Default::default()
///     },
/// );
///
/// // Act
/// let mut cx = Context::from_waker(Waker::noop());
/// let mut zero_fut = run_seed_host_port_contract(&deps, zero_params, payload.clone());
/// let zero_res = match Pin::as_mut(&mut zero_fut).poll(&mut cx) {
///     Poll::Ready(r) => r,
///     Poll::Pending => return Err("unexpected pending zero future".into()),
/// };
/// let mut ok_fut = run_seed_host_port_contract(&deps, valid_params, payload);
/// let ok_res = match Pin::as_mut(&mut ok_fut).poll(&mut cx) {
///     Poll::Ready(r) => r?,
///     Poll::Pending => return Err("unexpected pending ok future".into()),
/// };
///
/// // Assert
/// assert_eq!(zero_res, Err(SeedHostPortContractError::ZeroInitialTimestamp));
/// assert_eq!(ok_res.member_id, SeedHostIdentifier::Owned);
/// assert_eq!(ok_res.verified_check_count, 7);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[must_use]
pub fn run_seed_host_port_contract<'a>(
    deps: &'a SeedHostPortContractRunnerDeps,
    params: SeedHostPortContractRunnerParams,
    payload: SeedHostPortContractPayload,
) -> SeedHostPortContractFuture<'a> {
    if params.entry_modes.is_empty() {
        return Box::pin(std::future::ready(Err(
            SeedHostPortContractError::EmptyEntryModes,
        )));
    }
    if params.proptest_cases == 0_u32 {
        return Box::pin(std::future::ready(Err(
            SeedHostPortContractError::ZeroProptestCases,
        )));
    }
    if params.initial_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS {
        return Box::pin(std::future::ready(Err(
            SeedHostPortContractError::ZeroInitialTimestamp,
        )));
    }

    // Pre-generate Send-safe deterministic proptest samples ahead of any .await point.
    let samples = pregenerate_contract_samples(params.deterministic_seed, params.proptest_cases);
    let subject_factory = Arc::clone(&deps.subject_factory);

    Box::pin(async move {
        let declaration = subject_factory.read_subject_declaration(
            ReadPortSubjectDeclarationParams,
            ReadPortSubjectDeclarationPayload,
        );
        let defaults = pick_declaration_defaults(&declaration);
        let mut verified_case_count = 0_u32;

        // Check 1: BaselineProducerAndConsumerContracts
        let harness_adapter = Arc::new(SubjectFactoryHarnessAdapter {
            subject_factory: Arc::clone(&subject_factory),
            initial_unix_millis: params.initial_unix_millis,
        });
        let call_deps = SeedHostContractRunnerDeps {
            harness: harness_adapter,
        };
        let call_params = SeedHostContractRunnerParams {
            entry_modes: params.entry_modes.clone(),
            proptest_cases: params.proptest_cases,
            deterministic_seed: params.deterministic_seed,
        };
        let producer_summary = run_seed_host_producer_contract(
            &call_deps,
            call_params.clone(),
            SeedHostProducerContractPayload {
                regression_cases: payload.producer_regressions,
            },
        )
        .await
        .map_err(SeedHostPortContractError::BaselineContract)?;
        let consumer_summary = run_seed_host_consumer_contract(
            &call_deps,
            call_params,
            SeedHostConsumerContractPayload {
                regression_cases: payload.consumer_regressions,
            },
        )
        .await
        .map_err(SeedHostPortContractError::BaselineContract)?;
        let baseline_cases = u32::try_from(
            producer_summary
                .cases_verified
                .saturating_add(consumer_summary.cases_verified),
        )
        .unwrap_or(u32::MAX);
        verified_case_count = verified_case_count.saturating_add(baseline_cases);

        // Checks 2..=7 across all requested entry modes and pre-generated samples
        let mut seq = 1_000_u64;
        for &entry_mode in &params.entry_modes {
            for sample in &samples {
                let custody_ctx = CustodyCheckContext {
                    subject_factory: &subject_factory,
                    declaration: &declaration,
                    defaults: &defaults,
                    entry_mode,
                    sample,
                    seed: params.deterministic_seed,
                    initial_unix_millis: params.initial_unix_millis,
                };
                let c2 = check_multi_homed_and_monotonic_retention(&custody_ctx, &mut seq).await?;
                let c3 = check_voluntary_lru_and_over_quota(&custody_ctx, &mut seq).await?;
                let c4 = check_compensable_saga_and_archive_parity(&custody_ctx, &mut seq).await?;

                let challenge_ctx = ChallengeAndLeaseContext {
                    subject_factory: &subject_factory,
                    declaration: &declaration,
                    defaults: &defaults,
                    entry_mode,
                    profile: params.profile,
                    sample,
                    seed: params.deterministic_seed,
                    initial_unix_millis: params.initial_unix_millis,
                };
                let c5 = check_option_c1_custody_challenges(&challenge_ctx, &mut seq).await?;
                let c6 = check_fencing_live_lease_and_mismatch(&challenge_ctx, &mut seq).await?;
                let c7 = check_lapsed_lease_reconciliation(&challenge_ctx, &mut seq).await?;

                verified_case_count = verified_case_count
                    .saturating_add(c2)
                    .saturating_add(c3)
                    .saturating_add(c4)
                    .saturating_add(c5)
                    .saturating_add(c6)
                    .saturating_add(c7);
            }
        }

        let verified_check_count = u16::try_from(SeedHostPortContractCheck::ALL.len()).unwrap_or(7);
        Ok(SeedHostPortContractReport {
            member_id: declaration.member_id(),
            profile: params.profile,
            verified_check_count,
            verified_case_count,
        })
    })
}
