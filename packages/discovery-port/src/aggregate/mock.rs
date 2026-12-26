//! Reusable `test-support` `<Type>Overrides`, `build_<type>` builders, and `mock_aggregate_discovery` standalone function mock for [`super`].

use std::collections::{BTreeMap, BTreeSet};

use protocol_products::deployment_identity::DeploymentIdFormDescriptor;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleRoot, MerkleRootConstructorParamsOverrides, build_merkle_root,
};
use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorKind};

use crate::acceptance::{
    DiscoveryAcceptedForms, DiscoveryAcceptedFormsOverrides, SeederMapChainServiceForms,
    build_discovery_accepted_forms,
};
use crate::declaration::{
    DiscoveryCandidatePeerSet, DiscoveryCandidatePeerSetOverrides, DiscoveryDeclarationOverrides,
    DiscoveryIdentifier, DiscoveryInnerServiceExpectation, DiscoveryInvocationPayload,
    DiscoveryInvocationPayloadOverrides, DiscoveryLocatorQueryForm, DiscoveryStagePlanParams,
    DiscoveryStagePlanParamsOverrides, SeederMapInnerChainReadExpectationOverrides,
    build_discovery_candidate_peer_set, build_discovery_declaration,
    build_discovery_invocation_payload, build_discovery_stage_plan_params,
    build_seeder_map_inner_chain_read_expectation,
};
use crate::error::NonEmptyDiscoverySourceFailures;

use super::interface::{
    AggregateDiscoveryDeps, AggregateDiscoveryFuture, AggregateDiscoveryParams,
    AggregateDiscoveryPayload, AggregateDiscoverySuccessReturn, DiscoveryMemberDeclarationMap,
    DiscoveryMemberPortMap,
};

const DEFAULT_ROOT_ONLY_QUERY_FORM: DiscoveryLocatorQueryForm =
    DiscoveryLocatorQueryForm::RootOnly {
        locator_kind: SwarmLocatorKind::BitTorrentV1,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };

const DEFAULT_DEPLOYMENT_QUERY_FORM: DiscoveryLocatorQueryForm =
    DiscoveryLocatorQueryForm::DeploymentCiphertext {
        locator_kind: SwarmLocatorKind::BitTorrentV1,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
    };

/// Optional overrides for [`build_aggregate_discovery_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AggregateDiscoveryDepsOverrides;

/// Builds [`AggregateDiscoveryDeps`] taking `members` as a handed leading parameter ahead of `overrides` without introducing a duplicate port substitute ahead of `port_substitute`.
#[must_use]
pub fn build_aggregate_discovery_deps(
    members: DiscoveryMemberPortMap,
    _overrides: AggregateDiscoveryDepsOverrides,
) -> AggregateDiscoveryDeps {
    AggregateDiscoveryDeps { members }
}

/// Optional field overrides for [`build_aggregate_discovery_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AggregateDiscoveryParamsOverrides {
    /// Optional replacement [`DiscoveryMemberDeclarationMap`].
    pub declarations: Option<DiscoveryMemberDeclarationMap>,
    /// Optional replacement [`DiscoveryStagePlanParams`].
    pub stage_plan: Option<DiscoveryStagePlanParams>,
    /// Optional replacement `Option<SeederMapChainServiceForms>` (`None` defaults to `None`).
    pub seeder_map_chain_service: Option<Option<SeederMapChainServiceForms>>,
}

/// Builds valid [`AggregateDiscoveryParams`] defaulting `stage_plan` via [`build_discovery_stage_plan_params`], `declarations` in bijection with `stage_plan.configured_sources()`, and `seeder_map_chain_service` to `None`.
///
/// # Examples
///
/// ```
/// // Covers: SW-02@v3
/// // Contract: build_aggregate_discovery_params constructs declaration maps in exact bijection with stage_plan.configured_sources(), pairing SeederMap with SeederMapChainLocators and non-SeederMap sources with DiscoveryInnerServiceExpectation::None.
/// // Arrange: default AggregateDiscoveryParamsOverrides and a custom Local-plus-Pex DiscoveryStagePlanParams override.
/// // Act: call build_aggregate_discovery_params with Default::default() and with the custom stage_plan override.
/// // Assert: default params configure {Dht, Tracker, SeederMap} with SeederMapChainLocators only on SeederMap, while overridden params configure {Local, Pex} with None inner expectations.
/// use std::collections::BTreeSet;
/// use discovery_port::aggregate::{
///     AggregateDiscoveryParamsOverrides, build_aggregate_discovery_params,
/// };
/// use discovery_port::declaration::{
///     DiscoveryIdentifier, DiscoveryInnerServiceExpectation,
///     DiscoveryStagePlanParamsOverrides, build_discovery_stage_plan_params,
/// };
///
/// // Arrange
/// let custom_plan = build_discovery_stage_plan_params(DiscoveryStagePlanParamsOverrides {
///     configured_sources: Some(BTreeSet::from([
///         DiscoveryIdentifier::Local,
///         DiscoveryIdentifier::Pex,
///     ])),
///     ..DiscoveryStagePlanParamsOverrides::default()
/// });
///
/// // Act
/// let default_params =
///     build_aggregate_discovery_params(AggregateDiscoveryParamsOverrides::default());
/// let custom_params = build_aggregate_discovery_params(AggregateDiscoveryParamsOverrides {
///     stage_plan: Some(custom_plan),
///     ..AggregateDiscoveryParamsOverrides::default()
/// });
///
/// // Assert
/// assert_eq!(
///     default_params.declarations.keys().copied().collect::<BTreeSet<_>>(),
///     BTreeSet::from([
///         DiscoveryIdentifier::Dht,
///         DiscoveryIdentifier::Tracker,
///         DiscoveryIdentifier::SeederMap,
///     ])
/// );
/// assert!(matches!(
///     default_params.declarations[&DiscoveryIdentifier::SeederMap].inner_service_expectation(),
///     DiscoveryInnerServiceExpectation::SeederMapChainLocators(_)
/// ));
/// assert_eq!(
///     default_params.declarations[&DiscoveryIdentifier::Dht].inner_service_expectation(),
///     &DiscoveryInnerServiceExpectation::None
/// );
/// assert_eq!(
///     default_params.declarations[&DiscoveryIdentifier::Tracker].inner_service_expectation(),
///     &DiscoveryInnerServiceExpectation::None
/// );
/// assert_eq!(
///     custom_params.declarations.keys().copied().collect::<BTreeSet<_>>(),
///     BTreeSet::from([DiscoveryIdentifier::Local, DiscoveryIdentifier::Pex])
/// );
/// assert_eq!(
///     custom_params.declarations[&DiscoveryIdentifier::Local].inner_service_expectation(),
///     &DiscoveryInnerServiceExpectation::None
/// );
/// assert_eq!(
///     custom_params.declarations[&DiscoveryIdentifier::Pex].inner_service_expectation(),
///     &DiscoveryInnerServiceExpectation::None
/// );
/// ```
#[must_use]
pub fn build_aggregate_discovery_params(
    overrides: AggregateDiscoveryParamsOverrides,
) -> AggregateDiscoveryParams {
    let stage_plan = overrides.stage_plan.unwrap_or_else(|| {
        build_discovery_stage_plan_params(DiscoveryStagePlanParamsOverrides::default())
    });
    let declarations = overrides.declarations.unwrap_or_else(|| {
        let mut map = BTreeMap::new();
        for &member in stage_plan.configured_sources() {
            let (accepted_query_forms, inner_service_expectation) = match member {
                DiscoveryIdentifier::Local
                | DiscoveryIdentifier::Dht
                | DiscoveryIdentifier::Pex
                | DiscoveryIdentifier::Tracker => (
                    BTreeSet::from([DEFAULT_ROOT_ONLY_QUERY_FORM, DEFAULT_DEPLOYMENT_QUERY_FORM]),
                    DiscoveryInnerServiceExpectation::None,
                ),
                DiscoveryIdentifier::SeederMap => (
                    BTreeSet::from([DEFAULT_DEPLOYMENT_QUERY_FORM]),
                    DiscoveryInnerServiceExpectation::SeederMapChainLocators(
                        build_seeder_map_inner_chain_read_expectation(
                            SeederMapInnerChainReadExpectationOverrides::default(),
                        ),
                    ),
                ),
            };
            map.insert(
                member,
                build_discovery_declaration(DiscoveryDeclarationOverrides {
                    identifier: Some(member),
                    accepted_query_forms: Some(accepted_query_forms),
                    inner_service_expectation: Some(inner_service_expectation),
                    ..DiscoveryDeclarationOverrides::default()
                }),
            );
        }
        map
    });
    AggregateDiscoveryParams {
        declarations,
        stage_plan,
        seeder_map_chain_service: overrides.seeder_map_chain_service.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_aggregate_discovery_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AggregateDiscoveryPayloadOverrides {
    /// Optional replacement [`DiscoveryInvocationPayload`].
    pub invocation: Option<DiscoveryInvocationPayload>,
    /// Optional replacement prior stage [`DiscoveryCandidatePeerSet`] (`None` defaults to `None`).
    pub existing_peer_set: Option<Option<DiscoveryCandidatePeerSet>>,
}

/// Builds a valid [`AggregateDiscoveryPayload`] defaulting `invocation` via [`build_discovery_invocation_payload`] and `existing_peer_set` to `None`.
#[must_use]
pub fn build_aggregate_discovery_payload(
    overrides: AggregateDiscoveryPayloadOverrides,
) -> AggregateDiscoveryPayload {
    AggregateDiscoveryPayload {
        invocation: overrides.invocation.unwrap_or_else(|| {
            build_discovery_invocation_payload(DiscoveryInvocationPayloadOverrides::default())
        }),
        existing_peer_set: overrides.existing_peer_set.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_aggregate_discovery_success_return`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct AggregateDiscoverySuccessReturnOverrides {
    /// Optional replacement [`DiscoveryAcceptedForms`].
    pub accepted_forms: Option<DiscoveryAcceptedForms>,
    /// Optional replacement stage-admitted [`DiscoveryCandidatePeerSet`].
    pub candidate_peer_set: Option<DiscoveryCandidatePeerSet>,
    /// Optional replacement authenticated target [`MerkleRoot`].
    pub expected_object_root: Option<MerkleRoot>,
    /// Optional replacement non-empty succeeded [`DiscoveryIdentifier`] set.
    pub succeeded_sources: Option<BTreeSet<DiscoveryIdentifier>>,
    /// Optional replacement `Option<NonEmptyDiscoverySourceFailures>` (`None` defaults to `None`).
    pub isolated_source_failures: Option<Option<NonEmptyDiscoverySourceFailures>>,
    /// Optional replacement `newly_admitted_count`.
    pub newly_admitted_count: Option<usize>,
    /// Optional replacement `duplicate_count`.
    pub duplicate_count: Option<usize>,
    /// Optional replacement `capacity_dropped_count`.
    pub capacity_dropped_count: Option<usize>,
}

/// Builds a valid [`AggregateDiscoverySuccessReturn`] composing defaults from [`build_discovery_accepted_forms`] and [`build_discovery_candidate_peer_set`] with `isolated_source_failures: None`.
#[must_use]
pub fn build_aggregate_discovery_success_return(
    overrides: AggregateDiscoverySuccessReturnOverrides,
) -> AggregateDiscoverySuccessReturn {
    let accepted_forms = overrides.accepted_forms.unwrap_or_else(|| {
        build_discovery_accepted_forms(DiscoveryAcceptedFormsOverrides::default())
    });
    let candidate_peer_set = overrides.candidate_peer_set.unwrap_or_else(|| {
        build_discovery_candidate_peer_set(DiscoveryCandidatePeerSetOverrides {
            output_form: Some(accepted_forms.stage_output_form),
            ..DiscoveryCandidatePeerSetOverrides::default()
        })
    });
    let expected_object_root = overrides.expected_object_root.unwrap_or_else(|| {
        build_merkle_root(MerkleRootConstructorParamsOverrides {
            scheme_id: Some(accepted_forms.inherited_scheme_id),
            bytes: None,
        })
    });
    let succeeded_sources = overrides.succeeded_sources.unwrap_or_else(|| {
        let mut sources: BTreeSet<DiscoveryIdentifier> =
            accepted_forms.member_output_forms.keys().copied().collect();
        if sources.is_empty() {
            sources.extend(candidate_peer_set.contributing_sources().iter().copied());
        }
        if sources.is_empty() {
            sources.insert(DiscoveryIdentifier::Dht);
        }
        sources
    });
    let newly_admitted_count = overrides
        .newly_admitted_count
        .unwrap_or_else(|| candidate_peer_set.candidates().len());
    AggregateDiscoverySuccessReturn {
        accepted_forms,
        candidate_peer_set,
        expected_object_root,
        succeeded_sources,
        isolated_source_failures: overrides.isolated_source_failures.unwrap_or(None),
        newly_admitted_count,
        duplicate_count: overrides.duplicate_count.unwrap_or(0),
        capacity_dropped_count: overrides.capacity_dropped_count.unwrap_or(0),
    }
}

/// Production-signature standalone function mock matching [`super::AggregateDiscoveryFn`].
pub fn mock_aggregate_discovery<'a>(
    _deps: &'a AggregateDiscoveryDeps,
    _params: AggregateDiscoveryParams,
    _payload: AggregateDiscoveryPayload,
) -> AggregateDiscoveryFuture<'a> {
    Box::pin(std::future::ready(Ok(
        build_aggregate_discovery_success_return(
            AggregateDiscoverySuccessReturnOverrides::default(),
        ),
    )))
}
