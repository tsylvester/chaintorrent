//! Reusable four-slot port-contract runner [`run_package_host_port_contract`] with direct `tracing::Instrument` telemetry for [`super`].

use std::collections::{BTreeMap, BTreeSet};

use protocol_products::merkle_commitment::PlaintextRootDisclosureMode;
use tracing::Instrument;

use crate::acceptance::{
    PackageHostAcceptanceDeps, PackageHostAcceptanceParams, PackageHostAcceptancePayload,
    accept_package_host,
};
use crate::call::{
    PackageHostConsumerContractPayload, PackageHostContractRunnerDeps,
    PackageHostContractRunnerParams, PackageHostContractViolation,
    PackageHostProducerContractPayload, run_package_host_consumer_contract,
    run_package_host_producer_contract,
};
use crate::declaration::{PackageHostOperationKind, UpstreamRegistryAvailability};
use crate::port::PackageHostPortParams;

use super::contract_checks::{
    build_plan_params, verify_loopback_readiness_and_serving, verify_unregistered_tarball_refusal,
};
use super::contract_checks_alias::verify_alias_order_and_competing_roots;
use super::contract_checks_packument_and_direct::{
    verify_direct_port_authority_and_recovery, verify_packument_portability,
};
use super::interface::{
    PackageHostPortContractCheck, PackageHostPortContractDeps, PackageHostPortContractFuture,
    PackageHostPortContractParams, PackageHostPortContractPayload, PackageHostPortContractReport,
    PackageHostPortContractReturn, PackageHostPortContractViolation,
};

fn emit_contract_telemetry(result: &PackageHostPortContractReturn) {
    match result {
        Ok(report) => {
            tracing::info!(
                member = report.identifier.name(),
                port_cases_verified = report.port_cases_verified,
                checks_verified = report.verified_checks.len(),
                "package_host_port_contract_verified"
            );
        }
        Err(violation) => {
            tracing::warn!(
                violation = %violation,
                "package_host_port_contract_violated"
            );
        }
    }
}

/// Reusable adapter-agnostic four-slot port-contract runner verifying producer/consumer contracts, loopback readiness & serving, order-independent `PR-02` alias evidence & competing-root refusal, `PR-09` online/offline packument portability, direct `IPackageHostPort` least-authority & single-use move recovery, and unregistered alias refusal (`XA-01`, `PR-01`, `PR-02`, `PR-09`).
///
/// # Examples
///
/// ```
/// // Covers: XA-01, PR-01, PR-02, PR-09, BRANCH-PORT-CONTRACT-ALL-CHECKS-VERIFIED
/// // Contract: run_package_host_port_contract executes all six PackageHostPortContractCheck categories over InMemoryPackageHostPortSubstitute and returns a complete PackageHostPortContractReport.
/// // Arrange: default InMemoryPackageHostPortSubstitute wired into PackageHostPortContractDeps, params with cases_per_form = 1, and default PackageHostPortContractPayload.
/// // Act: invoke run_package_host_port_contract and poll the returned future to completion.
/// // Assert: report verifies all six checks in PackageHostPortContractCheck::ALL with positive port_cases_verified.
/// use std::collections::BTreeSet;
/// use std::pin::Pin;
/// use std::task::{Context, Poll, Waker};
///
/// use package_host_port::declaration::PackageHostIdentifier;
/// use package_host_port::port_substitute::{
///     InMemoryPackageHostPortSubstituteOverrides, PackageHostPortContractCheck,
///     PackageHostPortContractDepsOverrides, PackageHostPortContractParamsOverrides,
///     PackageHostPortContractPayloadOverrides, build_in_memory_package_host_port_substitute,
///     build_package_host_port_contract_deps, build_package_host_port_contract_params,
///     build_package_host_port_contract_payload, run_package_host_port_contract,
/// };
///
/// // Arrange
/// let substitute = build_in_memory_package_host_port_substitute(
///     InMemoryPackageHostPortSubstituteOverrides::default(),
/// );
/// let deps = build_package_host_port_contract_deps(
///     substitute.into_shared_port(),
///     PackageHostPortContractDepsOverrides::default(),
/// );
/// let params = build_package_host_port_contract_params(PackageHostPortContractParamsOverrides {
///     cases_per_form: Some(1),
///     ..PackageHostPortContractParamsOverrides::default()
/// });
/// let payload =
///     build_package_host_port_contract_payload(PackageHostPortContractPayloadOverrides::default());
///
/// // Act
/// let mut future = run_package_host_port_contract(&deps, params, payload);
/// let mut cx = Context::from_waker(Waker::noop());
/// let report = match Pin::as_mut(&mut future).poll(&mut cx) {
///     Poll::Ready(res) => res?,
///     Poll::Pending => panic!("ready future unexpectedly returned Pending"),
/// };
///
/// // Assert
/// assert_eq!(report.identifier, PackageHostIdentifier::Npm);
/// assert!(report.port_cases_verified > 0);
/// assert_eq!(
///     report.verified_checks,
///     PackageHostPortContractCheck::ALL
///         .into_iter()
///         .collect::<BTreeSet<_>>()
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn run_package_host_port_contract<'a>(
    deps: &'a PackageHostPortContractDeps,
    params: PackageHostPortContractParams,
    payload: PackageHostPortContractPayload,
) -> PackageHostPortContractFuture<'a> {
    let span = tracing::info_span!(
        "package_host_port_contract",
        member = params.identifier.name(),
        cases_per_form = params.cases_per_form,
    );
    Box::pin(
        async move {
            let result = run_port_contract_inner(deps, params, payload).await;
            emit_contract_telemetry(&result);
            result
        }
        .instrument(span),
    )
}

async fn run_port_contract_inner(
    deps: &PackageHostPortContractDeps,
    params: PackageHostPortContractParams,
    payload: PackageHostPortContractPayload,
) -> PackageHostPortContractReturn {
    let Some(registered) = deps.call_deps.get_member(params.identifier) else {
        return Err(PackageHostPortContractViolation::UnregisteredTargetMember {
            identifier: params.identifier,
        });
    };
    let declaration = registered.declaration().clone();
    let Some(&default_policy) = declaration.admitted_evidence_policies().iter().next() else {
        return Err(PackageHostPortContractViolation::EmptyFixtureCoverage {
            check: PackageHostPortContractCheck::ProducerAndConsumerContracts,
        });
    };

    let stage_key = payload
        .corpus
        .base_execution_key
        .into_stage_idempotency_key();
    let pre_plan = build_plan_params(
        &declaration,
        PackageHostOperationKind::ServeLoopbackRequest,
        default_policy,
        UpstreamRegistryAvailability::Available,
    );
    let _ = accept_package_host(
        &PackageHostAcceptanceDeps,
        PackageHostAcceptanceParams {
            plan_params: pre_plan,
            expected_namespace_id: pre_plan.namespace.namespace_id_bytes32(),
            plaintext_disclosure_mode: PlaintextRootDisclosureMode::Public,
            expected_inner_selections: declaration.fixed_inner_selections().clone(),
        },
        PackageHostAcceptancePayload {
            declaration: &declaration,
            input_forms: PackageHostPortParams {
                plan_params: pre_plan,
            }
            .expected_input_forms(),
            offered_single_use_forms: BTreeMap::new(),
            stage_idempotency_key: Some(stage_key),
        },
    )
    .map_err(|refusal| {
        PackageHostPortContractViolation::CallContract(
            PackageHostContractViolation::DeclarationRejectedByAcceptance { refusal },
        )
    })?;

    let runner_deps = PackageHostContractRunnerDeps {
        call_deps: deps.call_deps.clone(),
    };
    let runner_params = PackageHostContractRunnerParams {
        identifier: params.identifier,
        cases_per_form: params.cases_per_form,
        proptest_seed: params.proptest_seed,
    };
    let producer_report = run_package_host_producer_contract(
        &runner_deps,
        runner_params,
        PackageHostProducerContractPayload {
            corpus: payload.corpus.clone(),
        },
    )
    .await
    .map_err(PackageHostPortContractViolation::CallContract)?;
    let consumer_report = run_package_host_consumer_contract(
        &runner_deps,
        runner_params,
        PackageHostConsumerContractPayload {
            corpus: payload.corpus.clone(),
            persisted_regressions: payload.persisted_regressions.clone(),
        },
    )
    .await
    .map_err(PackageHostPortContractViolation::CallContract)?;

    let mut verified_checks =
        BTreeSet::from([PackageHostPortContractCheck::ProducerAndConsumerContracts]);
    let mut port_cases_verified = 0_usize;

    let loopback_cases = verify_loopback_readiness_and_serving(
        deps,
        params.identifier,
        &declaration,
        default_policy,
        stage_key,
        &payload,
    )
    .await?;
    port_cases_verified = port_cases_verified.saturating_add(loopback_cases);
    verified_checks.insert(PackageHostPortContractCheck::LoopbackReadinessAndServing);

    let alias_cases = verify_alias_order_and_competing_roots(
        deps,
        params.identifier,
        &declaration,
        default_policy,
        stage_key,
        &payload,
    )
    .await?;
    port_cases_verified = port_cases_verified.saturating_add(alias_cases);
    verified_checks.insert(PackageHostPortContractCheck::AliasOrderIndependenceAndCompetingRoots);

    let packument_cases = verify_packument_portability(
        deps,
        params.identifier,
        &declaration,
        default_policy,
        stage_key,
        &payload,
    )
    .await?;
    port_cases_verified = port_cases_verified.saturating_add(packument_cases);
    verified_checks.insert(PackageHostPortContractCheck::OfflineAndOnlinePackumentPortability);

    let direct_cases = verify_direct_port_authority_and_recovery(
        registered,
        &declaration,
        default_policy,
        stage_key,
    )
    .await?;
    port_cases_verified = port_cases_verified.saturating_add(direct_cases);
    verified_checks.insert(PackageHostPortContractCheck::DirectPortLeastAuthorityAndRecovery);

    let unregistered_cases = verify_unregistered_tarball_refusal(
        deps,
        params.identifier,
        &declaration,
        default_policy,
        stage_key,
        &payload,
    )
    .await?;
    port_cases_verified = port_cases_verified.saturating_add(unregistered_cases);
    verified_checks.insert(PackageHostPortContractCheck::UnregisteredAliasAndBoundaryRefusal);

    Ok(PackageHostPortContractReport {
        identifier: params.identifier,
        producer_report,
        consumer_report,
        port_cases_verified,
        verified_checks,
    })
}
