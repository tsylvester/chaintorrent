//! Reusable four-slot port-contract runner [`run_platform_paths_port_contract`] executed over [`super::PlatformPathsPortSubstitute`] and real OS adapters (`SI-03`, `SI-05`, `ST-02`).

use crate::call::{
    PlatformPathsContractRunnerDeps, run_platform_paths_consumer_contract,
    run_platform_paths_producer_contract,
};

use super::interface_contract::{
    PlatformPathsPortContractDeps, PlatformPathsPortContractFuture,
    PlatformPathsPortContractParams, PlatformPathsPortContractPayload,
    PlatformPathsPortContractReport, PlatformPathsPortContractViolation,
};
use super::interface_identifiers::{
    PlatformPathsOuterRefusalScenario, PlatformPathsPortContractStage,
    PlatformPathsPortVerificationMode,
};
use super::port_contract_faults::{verify_outer_refusal_fixtures, verify_transient_recovery};
use super::port_contract_isolation::verify_principal_and_scope_isolation;
use super::port_contract_phases::{build_seeded_runner, verify_crash_repetition_determinism};

/// Executes the reusable four-slot `platform-paths-port` port-contract verification runner across fixture completeness, delegated producer and consumer contracts, crash-repetition determinism, principal and permission-scope isolation, outer-edge refusal fidelity, and transient retry recovery (`SI-03`, `SI-05`, `ST-02`).
///
/// # Examples
///
/// ```
/// // Covers: SI-03, SI-05, ST-02, BRANCH-CONTRACT-DEPS-FOR-PROFILE-VALID, BRANCH-PORT-CONTRACT-ALL-CHECKS-VERIFIED, BRANCH-PORT-CONTRACT-MISSING-DETERMINISTIC-FIXTURES
/// // Contract: run_platform_paths_port_contract verifies complete deterministic substitute bundles end-to-end and fails closed when deterministic fixtures are omitted.
/// // Arrange: a complete Linux XDG/FHS bundle wired via PlatformPathsPortSubstitute::try_contract_deps_for_profile and an incomplete bundle built with transient_recovery_port cleared to None.
/// // Act: poll run_platform_paths_port_contract on both bundles with 1 case per combination under CompleteDeterministic mode.
/// // Assert: the complete bundle resolves to Ok for member Linux with 6 verified outer-refusal scenarios and 1 verified transient recovery, while the incomplete bundle resolves to Err(MissingTransientRecoveryFixture).
/// use std::task::{Context, Poll, Waker};
/// use platform_paths_port::call::{
///     PlatformPathsContractRunnerParamsOverrides, build_platform_paths_contract_runner_params,
/// };
/// use platform_paths_port::declaration::PlatformPathsIdentifier;
/// use platform_paths_port::port_substitute::{
///     PlatformPathsPortContractDepsOverrides, PlatformPathsPortContractParamsOverrides,
///     PlatformPathsPortContractViolation, PlatformPathsPortSubstitute,
///     PlatformPathsPortVerificationMode, build_platform_paths_port_contract_deps,
///     build_platform_paths_port_contract_params, build_platform_paths_port_contract_payload,
///     build_substitute_contract_deps_params, run_platform_paths_port_contract,
/// };
///
/// // Arrange
/// let complete_deps = PlatformPathsPortSubstitute::try_contract_deps_for_profile(
///     build_substitute_contract_deps_params(Default::default()),
/// )?;
/// let incomplete_deps = build_platform_paths_port_contract_deps(
///     PlatformPathsPortContractDepsOverrides {
///         transient_recovery_port: Some(None),
///         ..Default::default()
///     },
/// );
/// let params = build_platform_paths_port_contract_params(PlatformPathsPortContractParamsOverrides {
///     verification_mode: Some(PlatformPathsPortVerificationMode::CompleteDeterministic),
///     runner_params: Some(build_platform_paths_contract_runner_params(
///         PlatformPathsContractRunnerParamsOverrides {
///             cases_per_combination: Some(1_u16),
///             deterministic_seed: None,
///         },
///     )),
/// });
/// let payload = build_platform_paths_port_contract_payload(Default::default());
/// let mut cx = Context::from_waker(Waker::noop());
///
/// // Act
/// let mut ok_fut = run_platform_paths_port_contract(&complete_deps, params, payload.clone());
/// let mut err_fut = run_platform_paths_port_contract(&incomplete_deps, params, payload);
/// let ok_poll = ok_fut.as_mut().poll(&mut cx);
/// let err_poll = err_fut.as_mut().poll(&mut cx);
///
/// // Assert
/// assert!(matches!(
///     ok_poll,
///     Poll::Ready(Ok(report))
///         if report.member == PlatformPathsIdentifier::Linux
///             && report.verified_outer_refusal_scenarios == 6_usize
///             && report.verified_transient_recoveries == 1_usize
/// ));
/// assert_eq!(
///     err_poll,
///     Poll::Ready(Err(
///         PlatformPathsPortContractViolation::MissingTransientRecoveryFixture
///     ))
/// );
/// Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn run_platform_paths_port_contract<'a>(
    deps: &'a PlatformPathsPortContractDeps,
    params: PlatformPathsPortContractParams,
    payload: PlatformPathsPortContractPayload,
) -> PlatformPathsPortContractFuture<'a> {
    Box::pin(async move {
        match params.verification_mode {
            PlatformPathsPortVerificationMode::CompleteDeterministic => {
                for scenario in PlatformPathsOuterRefusalScenario::ALL {
                    if !deps.refusal_fixtures.contains_key(&scenario) {
                        return Err(
                            PlatformPathsPortContractViolation::MissingOuterRefusalFixture {
                                missing_scenario: scenario,
                            },
                        );
                    }
                }
                if deps.transient_recovery_port.is_none() {
                    return Err(
                        PlatformPathsPortContractViolation::MissingTransientRecoveryFixture,
                    );
                }
            }
            PlatformPathsPortVerificationMode::LiveHostEnvironment => {}
        }

        let runner_deps = PlatformPathsContractRunnerDeps {
            registered_member: deps.healthy_member.clone(),
        };
        let producer_report = run_platform_paths_producer_contract(
            &runner_deps,
            params.runner_params,
            payload.runner_payload.clone(),
        )
        .await
        .map_err(|violation| {
            PlatformPathsPortContractViolation::ProducerOrConsumerContract {
                stage: PlatformPathsPortContractStage::ProducerContract,
                violation,
            }
        })?;

        let consumer_report = run_platform_paths_consumer_contract(
            &runner_deps,
            params.runner_params,
            payload.runner_payload.clone(),
        )
        .await
        .map_err(|violation| {
            PlatformPathsPortContractViolation::ProducerOrConsumerContract {
                stage: PlatformPathsPortContractStage::ConsumerContract,
                violation,
            }
        })?;

        let mut runner = build_seeded_runner(params.runner_params.deterministic_seed);
        let verified_repeatability_probes = verify_crash_repetition_determinism(
            &deps.healthy_member,
            &payload.runner_payload,
            &mut runner,
        )
        .await?;
        let isolation_counts = verify_principal_and_scope_isolation(
            &deps.healthy_member,
            &payload.runner_payload,
            &mut runner,
        )
        .await?;
        let verified_outer_refusal_scenarios =
            verify_outer_refusal_fixtures(deps, &payload.runner_payload, &mut runner).await?;
        let verified_transient_recoveries =
            verify_transient_recovery(deps, &payload.runner_payload, &mut runner).await?;

        Ok(PlatformPathsPortContractReport {
            member: deps.healthy_member.member(),
            verification_mode: params.verification_mode,
            producer_report,
            consumer_report,
            verified_repeatability_probes,
            verified_principal_isolation_pairs: isolation_counts.principal_pairs,
            verified_permission_scope_pairs: isolation_counts.scope_pairs,
            verified_outer_refusal_scenarios,
            verified_transient_recoveries,
        })
    })
}
