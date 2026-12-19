//! Reusable `test-support` `<Type>Overrides`, `build_<type>` builders, and `mock_run_discovery_port_contract` function mock for harness and port-contract runner types in [`super`].

use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKey, StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};

use crate::acceptance::{
    SeederMapChainServiceForms, SeederMapChainServiceFormsOverrides,
    build_seeder_map_chain_service_forms,
};
use crate::call::{
    DiscoveryConsumerRegressionCase, DiscoveryContractSeedQuery, DiscoveryProducerRegressionCase,
    IDiscoveryContractFixture,
};
use crate::declaration::{
    DiscoveryDeclaration, DiscoveryDeclarationOverrides, DiscoveryIdentifier,
    DiscoveryInnerServiceExpectation, DiscoveryStagePlanParams, DiscoveryStagePlanParamsOverrides,
    build_discovery_declaration, build_discovery_stage_plan_params,
};
use crate::port::IDiscoveryPort;

use super::interface::DiscoveryPortContractCheck;
use super::interface_harness::{
    ApplyDiscoveryPortContractScenarioParams, ApplyDiscoveryPortContractScenarioPayload,
    ApplyDiscoveryPortContractScenarioSuccessReturn, DiscoveryPortContractDeps,
    DiscoveryPortContractError, DiscoveryPortContractFuture, DiscoveryPortContractParams,
    DiscoveryPortContractPayload, DiscoveryPortContractScenario,
    DiscoveryPortContractSuccessReturn, IDiscoveryPortContractHarness,
};

/// Optional field overrides for [`build_apply_discovery_port_contract_scenario_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ApplyDiscoveryPortContractScenarioParamsOverrides {
    /// Optional replacement [`DiscoveryDeclaration`].
    pub declaration: Option<DiscoveryDeclaration>,
    /// Optional replacement [`DiscoveryStagePlanParams`].
    pub stage_plan: Option<DiscoveryStagePlanParams>,
}

/// Builds valid [`ApplyDiscoveryPortContractScenarioParams`] defaulting to `build_discovery_declaration` and `build_discovery_stage_plan_params`.
#[must_use]
pub fn build_apply_discovery_port_contract_scenario_params(
    overrides: ApplyDiscoveryPortContractScenarioParamsOverrides,
) -> ApplyDiscoveryPortContractScenarioParams {
    ApplyDiscoveryPortContractScenarioParams {
        declaration: overrides.declaration.unwrap_or_else(|| {
            build_discovery_declaration(DiscoveryDeclarationOverrides::default())
        }),
        stage_plan: overrides.stage_plan.unwrap_or_else(|| {
            build_discovery_stage_plan_params(DiscoveryStagePlanParamsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_apply_discovery_port_contract_scenario_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ApplyDiscoveryPortContractScenarioPayloadOverrides {
    /// Optional replacement [`DiscoveryPortContractScenario`].
    pub scenario: Option<DiscoveryPortContractScenario>,
    /// Optional replacement `Option<DiscoveryContractSeedQuery>`.
    pub seed_query: Option<Option<DiscoveryContractSeedQuery>>,
}

/// Builds valid [`ApplyDiscoveryPortContractScenarioPayload`] defaulting to `ResetAvailable` with `seed_query: None`.
#[must_use]
pub fn build_apply_discovery_port_contract_scenario_payload(
    overrides: ApplyDiscoveryPortContractScenarioPayloadOverrides,
) -> ApplyDiscoveryPortContractScenarioPayload {
    ApplyDiscoveryPortContractScenarioPayload {
        scenario: overrides
            .scenario
            .unwrap_or(DiscoveryPortContractScenario::ResetAvailable),
        seed_query: overrides.seed_query.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_apply_discovery_port_contract_scenario_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ApplyDiscoveryPortContractScenarioSuccessReturnOverrides {
    /// Optional replacement `applied` flag.
    pub applied: Option<bool>,
}

/// Builds valid [`ApplyDiscoveryPortContractScenarioSuccessReturn`] defaulting `applied` to `true`.
#[must_use]
pub fn build_apply_discovery_port_contract_scenario_success_return(
    overrides: ApplyDiscoveryPortContractScenarioSuccessReturnOverrides,
) -> ApplyDiscoveryPortContractScenarioSuccessReturn {
    ApplyDiscoveryPortContractScenarioSuccessReturn {
        applied: overrides.applied.unwrap_or(true),
    }
}

/// Optional overrides for [`build_discovery_port_contract_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DiscoveryPortContractDepsOverrides;

/// Builds [`DiscoveryPortContractDeps`] taking handed `port`, `fixture`, and `harness` collaborators in field order ahead of fieldless `overrides`.
#[must_use]
pub fn build_discovery_port_contract_deps(
    port: Arc<dyn IDiscoveryPort>,
    fixture: Arc<dyn IDiscoveryContractFixture>,
    harness: Arc<dyn IDiscoveryPortContractHarness>,
    _overrides: DiscoveryPortContractDepsOverrides,
) -> DiscoveryPortContractDeps {
    DiscoveryPortContractDeps {
        port,
        fixture,
        harness,
    }
}

/// Optional field overrides for [`build_discovery_port_contract_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DiscoveryPortContractParamsOverrides {
    /// Optional replacement [`DiscoveryDeclaration`].
    pub declaration: Option<DiscoveryDeclaration>,
    /// Optional replacement `Option<SeederMapChainServiceForms>`.
    pub seeder_map_chain_service: Option<Option<SeederMapChainServiceForms>>,
    /// Optional replacement `cases_per_accepted_form`.
    pub cases_per_accepted_form: Option<u32>,
}

/// Builds valid [`DiscoveryPortContractParams`] supplying `SeederMapChainServiceForms` automatically when `declaration` carries `SeederMapChainLocators`.
#[must_use]
pub fn build_discovery_port_contract_params(
    overrides: DiscoveryPortContractParamsOverrides,
) -> DiscoveryPortContractParams {
    let declaration = overrides
        .declaration
        .unwrap_or_else(|| build_discovery_declaration(DiscoveryDeclarationOverrides::default()));
    let seeder_map_chain_service =
        overrides.seeder_map_chain_service.unwrap_or_else(|| {
            match declaration.inner_service_expectation() {
                DiscoveryInnerServiceExpectation::None => None,
                DiscoveryInnerServiceExpectation::SeederMapChainLocators(_) => {
                    Some(build_seeder_map_chain_service_forms(
                        SeederMapChainServiceFormsOverrides::default(),
                    ))
                }
            }
        });
    DiscoveryPortContractParams {
        declaration,
        seeder_map_chain_service,
        cases_per_accepted_form: overrides.cases_per_accepted_form.unwrap_or(1_u32),
    }
}

/// Optional field overrides for [`build_discovery_port_contract_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DiscoveryPortContractPayloadOverrides {
    /// Optional replacement [`StageIdempotencyKey`].
    pub idempotency_key: Option<StageIdempotencyKey>,
    /// Optional replacement persisted producer regression cases.
    pub producer_regressions: Option<Vec<DiscoveryProducerRegressionCase>>,
    /// Optional replacement persisted consumer regression cases.
    pub consumer_regressions: Option<Vec<DiscoveryConsumerRegressionCase>>,
}

/// Builds valid [`DiscoveryPortContractPayload`] defaulting to `StageExecution` idempotency scope and empty regression vectors.
#[must_use]
pub fn build_discovery_port_contract_payload(
    overrides: DiscoveryPortContractPayloadOverrides,
) -> DiscoveryPortContractPayload {
    DiscoveryPortContractPayload {
        idempotency_key: overrides.idempotency_key.unwrap_or_else(|| {
            build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default())
        }),
        producer_regressions: overrides.producer_regressions.unwrap_or_default(),
        consumer_regressions: overrides.consumer_regressions.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_discovery_port_contract_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DiscoveryPortContractSuccessReturnOverrides {
    /// Optional replacement `producer_cases_verified`.
    pub producer_cases_verified: Option<usize>,
    /// Optional replacement `consumer_cases_verified`.
    pub consumer_cases_verified: Option<usize>,
    /// Optional replacement `stateful_and_resilience_cases_verified`.
    pub stateful_and_resilience_cases_verified: Option<usize>,
    /// Optional replacement `total_cases_verified`.
    pub total_cases_verified: Option<usize>,
}

/// Builds valid [`DiscoveryPortContractSuccessReturn`] conserving `total_cases_verified` across overridden counters.
#[must_use]
pub fn build_discovery_port_contract_success_return(
    overrides: DiscoveryPortContractSuccessReturnOverrides,
) -> DiscoveryPortContractSuccessReturn {
    let producer_cases_verified = overrides.producer_cases_verified.unwrap_or(1_usize);
    let consumer_cases_verified = overrides.consumer_cases_verified.unwrap_or(1_usize);
    let stateful_and_resilience_cases_verified = overrides
        .stateful_and_resilience_cases_verified
        .unwrap_or(1_usize);
    let total_cases_verified = overrides.total_cases_verified.unwrap_or_else(|| {
        producer_cases_verified
            .saturating_add(consumer_cases_verified)
            .saturating_add(stateful_and_resilience_cases_verified)
    });
    DiscoveryPortContractSuccessReturn {
        producer_cases_verified,
        consumer_cases_verified,
        stateful_and_resilience_cases_verified,
        total_cases_verified,
    }
}

/// Optional field overrides for [`build_discovery_port_contract_error`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DiscoveryPortContractErrorOverrides {
    /// Optional replacement [`DiscoveryPortContractCheck`].
    pub failed_check: Option<DiscoveryPortContractCheck>,
    /// Optional replacement [`DiscoveryIdentifier`].
    pub member: Option<DiscoveryIdentifier>,
    /// Optional replacement secret-free diagnostic message.
    pub diagnostic: Option<String>,
}

/// Builds valid [`DiscoveryPortContractError`] with secret-free diagnostic defaults.
#[must_use]
pub fn build_discovery_port_contract_error(
    overrides: DiscoveryPortContractErrorOverrides,
) -> DiscoveryPortContractError {
    DiscoveryPortContractError {
        failed_check: overrides
            .failed_check
            .unwrap_or(DiscoveryPortContractCheck::ProducerConformance),
        member: overrides.member.unwrap_or(DiscoveryIdentifier::Dht),
        diagnostic: overrides
            .diagnostic
            .unwrap_or_else(|| String::from("sample port contract violation")),
    }
}

/// Production-signature function mock matching [`super::DiscoveryPortContractFn`].
pub fn mock_run_discovery_port_contract<'a>(
    _deps: &'a DiscoveryPortContractDeps,
    _params: DiscoveryPortContractParams,
    _payload: DiscoveryPortContractPayload,
) -> DiscoveryPortContractFuture<'a> {
    Box::pin(std::future::ready(Ok(
        build_discovery_port_contract_success_return(
            DiscoveryPortContractSuccessReturnOverrides::default(),
        ),
    )))
}
