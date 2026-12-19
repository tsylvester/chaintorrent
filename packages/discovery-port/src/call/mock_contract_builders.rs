//! Reusable `test-support` `<Type>Overrides`, `build_<type>` builders, and function mocks for producer-contract and consumer-contract runner types in [`super`].

use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKey, StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use protocol_products::merkle_commitment::CommitmentSchemeId;
use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorKind};

use crate::acceptance::{
    SeederMapChainServiceForms, SeederMapChainServiceFormsOverrides,
    build_seeder_map_chain_service_forms,
};
use crate::declaration::{
    DiscoveryAdmittedPeerPolicy, DiscoveryDeclaration, DiscoveryDeclarationOverrides,
    DiscoveryIdentifier, DiscoveryInnerServiceExpectation, DiscoveryLocatorQuery,
    DiscoveryLocatorQueryForm, DiscoveryLocatorQueryOverrides, build_discovery_declaration,
    build_discovery_locator_query,
};
use crate::port::IDiscoveryPort;

use super::interface_contract::{
    DiscoveryConsumerContractCheck, DiscoveryConsumerContractDeps, DiscoveryConsumerContractError,
    DiscoveryConsumerContractFuture, DiscoveryConsumerContractParams,
    DiscoveryConsumerContractPayload, DiscoveryConsumerContractSuccessReturn,
    DiscoveryConsumerRegressionCase, DiscoveryConsumerRegressionSubject,
    DiscoveryProducerContractCheck, DiscoveryProducerContractDeps, DiscoveryProducerContractError,
    DiscoveryProducerContractFuture, DiscoveryProducerContractParams,
    DiscoveryProducerContractPayload, DiscoveryProducerContractSuccessReturn,
    DiscoveryProducerRegressionCase, IDiscoveryContractFixture,
};

const DEFAULT_CONTRACT_QUERY_FORM: DiscoveryLocatorQueryForm =
    DiscoveryLocatorQueryForm::RootOnly {
        locator_kind: SwarmLocatorKind::BitTorrentV1,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };

/// Optional field overrides for [`build_discovery_producer_regression_case`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct DiscoveryProducerRegressionCaseOverrides {
    /// Optional replacement [`DiscoveryLocatorQueryForm`].
    pub query_form: Option<DiscoveryLocatorQueryForm>,
    /// Optional replacement [`SwarmCodecKind`].
    pub output_codec_kind: Option<SwarmCodecKind>,
    /// Optional replacement [`DiscoveryAdmittedPeerPolicy`].
    pub admitted_peer_policy: Option<DiscoveryAdmittedPeerPolicy>,
    /// Optional replacement [`DiscoveryLocatorQuery`].
    pub query: Option<DiscoveryLocatorQuery>,
}

/// Builds a valid [`DiscoveryProducerRegressionCase`] aligning `query` with `query_form`.
#[must_use]
pub fn build_discovery_producer_regression_case(
    overrides: DiscoveryProducerRegressionCaseOverrides,
) -> DiscoveryProducerRegressionCase {
    let query_form = overrides.query_form.unwrap_or(DEFAULT_CONTRACT_QUERY_FORM);
    let query = overrides.query.unwrap_or_else(|| {
        build_discovery_locator_query(DiscoveryLocatorQueryOverrides {
            query_form: Some(query_form),
            locators: None,
        })
    });
    DiscoveryProducerRegressionCase {
        query_form,
        output_codec_kind: overrides
            .output_codec_kind
            .unwrap_or(SwarmCodecKind::FieldFrame),
        admitted_peer_policy: overrides
            .admitted_peer_policy
            .unwrap_or(DiscoveryAdmittedPeerPolicy::GlobalUnicast),
        query,
    }
}

/// Optional overrides for [`build_discovery_producer_contract_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DiscoveryProducerContractDepsOverrides;

/// Builds [`DiscoveryProducerContractDeps`] taking handed `port` and `fixture` collaborators in field order ahead of fieldless `overrides`.
#[must_use]
pub fn build_discovery_producer_contract_deps(
    port: Arc<dyn IDiscoveryPort>,
    fixture: Arc<dyn IDiscoveryContractFixture>,
    _overrides: DiscoveryProducerContractDepsOverrides,
) -> DiscoveryProducerContractDeps {
    DiscoveryProducerContractDeps { port, fixture }
}

/// Optional field overrides for [`build_discovery_producer_contract_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DiscoveryProducerContractParamsOverrides {
    /// Optional replacement [`DiscoveryDeclaration`].
    pub declaration: Option<DiscoveryDeclaration>,
    /// Optional replacement `Option<SeederMapChainServiceForms>`.
    pub seeder_map_chain_service: Option<Option<SeederMapChainServiceForms>>,
    /// Optional replacement `cases_per_accepted_form`.
    pub cases_per_accepted_form: Option<u32>,
}

/// Builds valid [`DiscoveryProducerContractParams`] supplying `SeederMapChainServiceForms` automatically when `declaration` carries `SeederMapChainLocators`.
#[must_use]
pub fn build_discovery_producer_contract_params(
    overrides: DiscoveryProducerContractParamsOverrides,
) -> DiscoveryProducerContractParams {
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
    DiscoveryProducerContractParams {
        declaration,
        seeder_map_chain_service,
        cases_per_accepted_form: overrides.cases_per_accepted_form.unwrap_or(2_u32),
    }
}

/// Optional field overrides for [`build_discovery_producer_contract_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DiscoveryProducerContractPayloadOverrides {
    /// Optional replacement [`StageIdempotencyKey`].
    pub idempotency_key: Option<StageIdempotencyKey>,
    /// Optional replacement persisted [`DiscoveryProducerRegressionCase`] vector.
    pub regression_cases: Option<Vec<DiscoveryProducerRegressionCase>>,
}

/// Builds a valid [`DiscoveryProducerContractPayload`] defaulting to `StageExecution` idempotency scope and empty `regression_cases`.
#[must_use]
pub fn build_discovery_producer_contract_payload(
    overrides: DiscoveryProducerContractPayloadOverrides,
) -> DiscoveryProducerContractPayload {
    DiscoveryProducerContractPayload {
        idempotency_key: overrides.idempotency_key.unwrap_or_else(|| {
            build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default())
        }),
        regression_cases: overrides.regression_cases.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_discovery_producer_contract_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DiscoveryProducerContractSuccessReturnOverrides {
    /// Optional replacement `cases_verified`.
    pub cases_verified: Option<usize>,
}

/// Builds a valid [`DiscoveryProducerContractSuccessReturn`] defaulting `cases_verified` to `1`.
#[must_use]
pub fn build_discovery_producer_contract_success_return(
    overrides: DiscoveryProducerContractSuccessReturnOverrides,
) -> DiscoveryProducerContractSuccessReturn {
    DiscoveryProducerContractSuccessReturn {
        cases_verified: overrides.cases_verified.unwrap_or(1_usize),
    }
}

/// Optional field overrides for [`build_discovery_producer_contract_error`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DiscoveryProducerContractErrorOverrides {
    /// Optional replacement [`DiscoveryProducerContractCheck`].
    pub failed_check: Option<DiscoveryProducerContractCheck>,
    /// Optional replacement [`DiscoveryIdentifier`].
    pub member: Option<DiscoveryIdentifier>,
    /// Optional replacement `Option<DiscoveryProducerRegressionCase>`.
    pub regression_case: Option<Option<DiscoveryProducerRegressionCase>>,
    /// Optional replacement diagnostic message.
    pub diagnostic: Option<String>,
}

/// Builds a valid [`DiscoveryProducerContractError`] with secret-free diagnostic defaults.
#[must_use]
pub fn build_discovery_producer_contract_error(
    overrides: DiscoveryProducerContractErrorOverrides,
) -> DiscoveryProducerContractError {
    DiscoveryProducerContractError {
        failed_check: overrides
            .failed_check
            .unwrap_or(DiscoveryProducerContractCheck::PreRunAcceptance),
        member: overrides.member.unwrap_or(DiscoveryIdentifier::Dht),
        regression_case: overrides.regression_case.unwrap_or(None),
        diagnostic: overrides
            .diagnostic
            .unwrap_or_else(|| String::from("sample producer contract violation")),
    }
}

/// Production-signature function mock matching [`super::DiscoveryProducerContractFn`].
pub fn mock_run_discovery_producer_contract<'a>(
    _deps: &'a DiscoveryProducerContractDeps,
    _params: DiscoveryProducerContractParams,
    _payload: DiscoveryProducerContractPayload,
) -> DiscoveryProducerContractFuture<'a> {
    Box::pin(std::future::ready(Ok(
        build_discovery_producer_contract_success_return(
            DiscoveryProducerContractSuccessReturnOverrides::default(),
        ),
    )))
}

/// Optional field overrides for [`build_discovery_consumer_regression_case`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct DiscoveryConsumerRegressionCaseOverrides {
    /// Optional replacement [`DiscoveryConsumerRegressionSubject`].
    pub subject: Option<DiscoveryConsumerRegressionSubject>,
}

/// Builds a valid [`DiscoveryConsumerRegressionCase`] defaulting to an [`DiscoveryConsumerRegressionSubject::AcceptedQuery`] fixture.
#[must_use]
pub fn build_discovery_consumer_regression_case(
    overrides: DiscoveryConsumerRegressionCaseOverrides,
) -> DiscoveryConsumerRegressionCase {
    DiscoveryConsumerRegressionCase {
        subject: overrides.subject.unwrap_or_else(|| {
            DiscoveryConsumerRegressionSubject::AcceptedQuery {
                query_form: DEFAULT_CONTRACT_QUERY_FORM,
                output_codec_kind: SwarmCodecKind::FieldFrame,
                query: build_discovery_locator_query(DiscoveryLocatorQueryOverrides {
                    query_form: Some(DEFAULT_CONTRACT_QUERY_FORM),
                    locators: None,
                }),
            }
        }),
    }
}

/// Optional overrides for [`build_discovery_consumer_contract_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DiscoveryConsumerContractDepsOverrides;

/// Builds [`DiscoveryConsumerContractDeps`] taking handed `port` and `fixture` collaborators in field order ahead of fieldless `overrides`.
#[must_use]
pub fn build_discovery_consumer_contract_deps(
    port: Arc<dyn IDiscoveryPort>,
    fixture: Arc<dyn IDiscoveryContractFixture>,
    _overrides: DiscoveryConsumerContractDepsOverrides,
) -> DiscoveryConsumerContractDeps {
    DiscoveryConsumerContractDeps { port, fixture }
}

/// Optional field overrides for [`build_discovery_consumer_contract_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DiscoveryConsumerContractParamsOverrides {
    /// Optional replacement [`DiscoveryDeclaration`].
    pub declaration: Option<DiscoveryDeclaration>,
    /// Optional replacement `Option<SeederMapChainServiceForms>`.
    pub seeder_map_chain_service: Option<Option<SeederMapChainServiceForms>>,
    /// Optional replacement `cases_per_accepted_form`.
    pub cases_per_accepted_form: Option<u32>,
}

/// Builds valid [`DiscoveryConsumerContractParams`] supplying `SeederMapChainServiceForms` automatically when `declaration` carries `SeederMapChainLocators`.
#[must_use]
pub fn build_discovery_consumer_contract_params(
    overrides: DiscoveryConsumerContractParamsOverrides,
) -> DiscoveryConsumerContractParams {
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
    DiscoveryConsumerContractParams {
        declaration,
        seeder_map_chain_service,
        cases_per_accepted_form: overrides.cases_per_accepted_form.unwrap_or(2_u32),
    }
}

/// Optional field overrides for [`build_discovery_consumer_contract_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DiscoveryConsumerContractPayloadOverrides {
    /// Optional replacement [`StageIdempotencyKey`].
    pub idempotency_key: Option<StageIdempotencyKey>,
    /// Optional replacement persisted [`DiscoveryConsumerRegressionCase`] vector.
    pub regression_cases: Option<Vec<DiscoveryConsumerRegressionCase>>,
}

/// Builds a valid [`DiscoveryConsumerContractPayload`] defaulting to `StageExecution` idempotency scope and empty `regression_cases`.
#[must_use]
pub fn build_discovery_consumer_contract_payload(
    overrides: DiscoveryConsumerContractPayloadOverrides,
) -> DiscoveryConsumerContractPayload {
    DiscoveryConsumerContractPayload {
        idempotency_key: overrides.idempotency_key.unwrap_or_else(|| {
            build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default())
        }),
        regression_cases: overrides.regression_cases.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_discovery_consumer_contract_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DiscoveryConsumerContractSuccessReturnOverrides {
    /// Optional replacement `cases_verified`.
    pub cases_verified: Option<usize>,
}

/// Builds a valid [`DiscoveryConsumerContractSuccessReturn`] defaulting `cases_verified` to `1`.
#[must_use]
pub fn build_discovery_consumer_contract_success_return(
    overrides: DiscoveryConsumerContractSuccessReturnOverrides,
) -> DiscoveryConsumerContractSuccessReturn {
    DiscoveryConsumerContractSuccessReturn {
        cases_verified: overrides.cases_verified.unwrap_or(1_usize),
    }
}

/// Optional field overrides for [`build_discovery_consumer_contract_error`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DiscoveryConsumerContractErrorOverrides {
    /// Optional replacement [`DiscoveryConsumerContractCheck`].
    pub failed_check: Option<DiscoveryConsumerContractCheck>,
    /// Optional replacement [`DiscoveryIdentifier`].
    pub member: Option<DiscoveryIdentifier>,
    /// Optional replacement `Option<DiscoveryConsumerRegressionCase>`.
    pub regression_case: Option<Option<DiscoveryConsumerRegressionCase>>,
    /// Optional replacement diagnostic message.
    pub diagnostic: Option<String>,
}

/// Builds a valid [`DiscoveryConsumerContractError`] with secret-free diagnostic defaults.
#[must_use]
pub fn build_discovery_consumer_contract_error(
    overrides: DiscoveryConsumerContractErrorOverrides,
) -> DiscoveryConsumerContractError {
    DiscoveryConsumerContractError {
        failed_check: overrides
            .failed_check
            .unwrap_or(DiscoveryConsumerContractCheck::AcceptedFormsSucceed),
        member: overrides.member.unwrap_or(DiscoveryIdentifier::Dht),
        regression_case: overrides.regression_case.unwrap_or(None),
        diagnostic: overrides
            .diagnostic
            .unwrap_or_else(|| String::from("sample consumer contract violation")),
    }
}

/// Production-signature function mock matching [`super::DiscoveryConsumerContractFn`].
pub fn mock_run_discovery_consumer_contract<'a>(
    _deps: &'a DiscoveryConsumerContractDeps,
    _params: DiscoveryConsumerContractParams,
    _payload: DiscoveryConsumerContractPayload,
) -> DiscoveryConsumerContractFuture<'a> {
    Box::pin(std::future::ready(Ok(
        build_discovery_consumer_contract_success_return(
            DiscoveryConsumerContractSuccessReturnOverrides::default(),
        ),
    )))
}
