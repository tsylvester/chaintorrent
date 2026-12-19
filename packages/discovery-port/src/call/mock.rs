//! Reusable `test-support` `<Type>Overrides`, `build_<type>` builders, and `mock_call_discovery` function mock for [`super`] family-call and contract-fixture types.

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use protocol_products::merkle_commitment::{
    MerkleRoot, MerkleRootConstructorParamsOverrides, build_merkle_root,
};
use protocol_products::swarm_locators::{
    DecodeSwarmLocatorParams, SwarmCodecKind, SwarmLocatorView,
};

use crate::acceptance::{
    DiscoveryAcceptedForms, DiscoveryAcceptedFormsOverrides, SeederMapChainServiceForms,
    build_discovery_accepted_forms,
};
use crate::aggregate::{
    AggregateDiscoveryParamsOverrides, DiscoveryMemberDeclarationMap, DiscoveryMemberPortMap,
    build_aggregate_discovery_params,
};
use crate::declaration::{
    DiscoveryCandidatePeerSet, DiscoveryCandidatePeerSetOverrides, DiscoveryDeclaration,
    DiscoveryDeclarationOverrides, DiscoveryIdentifier, DiscoveryInvocationPayload,
    DiscoveryInvocationPayloadOverrides, DiscoveryLocatorQuery, DiscoveryLocatorQueryOverrides,
    DiscoveryMemberOutputForm, DiscoveryStagePlanParams, DiscoveryStagePlanParamsOverrides,
    build_discovery_candidate_peer_set, build_discovery_declaration,
    build_discovery_invocation_payload, build_discovery_locator_query,
    build_discovery_stage_plan_params,
};
use crate::error::NonEmptyDiscoverySourceFailures;

use super::interface::{
    DiscoveryCallDeps, DiscoveryCallFuture, DiscoveryCallParams, DiscoveryCallPayload,
    DiscoveryCallSelection, DiscoveryOutput,
};
use super::interface_contract::{
    DiscoveryContractSeedQuery, NoopDiscoveryContractFixture, SeedDiscoveryContractQueryParams,
    SeedDiscoveryContractQueryPayload, SeedDiscoveryContractQuerySuccessReturn,
};

/// Optional overrides for [`build_discovery_call_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DiscoveryCallDepsOverrides;

/// Builds [`DiscoveryCallDeps`] taking `members` as a handed leading parameter ahead of `overrides` without introducing a duplicate port substitute ahead of `port_substitute`.
#[must_use]
pub fn build_discovery_call_deps(
    members: DiscoveryMemberPortMap,
    _overrides: DiscoveryCallDepsOverrides,
) -> DiscoveryCallDeps {
    DiscoveryCallDeps { members }
}

/// Optional field overrides for [`build_discovery_call_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DiscoveryCallParamsOverrides {
    /// Optional replacement [`DiscoveryCallSelection`].
    pub selection: Option<DiscoveryCallSelection>,
    /// Optional replacement [`DiscoveryMemberDeclarationMap`].
    pub declarations: Option<DiscoveryMemberDeclarationMap>,
    /// Optional replacement [`DiscoveryStagePlanParams`].
    pub stage_plan: Option<DiscoveryStagePlanParams>,
    /// Optional replacement `Option<SeederMapChainServiceForms>` (`None` defaults to `None`).
    pub seeder_map_chain_service: Option<Option<SeederMapChainServiceForms>>,
}

/// Builds valid [`DiscoveryCallParams`] defaulting `selection` to [`DiscoveryCallSelection::ConfiguredStageSources`] and delegating `(declarations, stage_plan, seeder_map_chain_service)` defaults to [`build_aggregate_discovery_params`].
#[must_use]
pub fn build_discovery_call_params(overrides: DiscoveryCallParamsOverrides) -> DiscoveryCallParams {
    let aggregate_defaults = build_aggregate_discovery_params(AggregateDiscoveryParamsOverrides {
        declarations: overrides.declarations,
        stage_plan: overrides.stage_plan,
        seeder_map_chain_service: overrides.seeder_map_chain_service,
    });
    DiscoveryCallParams {
        selection: overrides
            .selection
            .unwrap_or(DiscoveryCallSelection::ConfiguredStageSources),
        declarations: aggregate_defaults.declarations,
        stage_plan: aggregate_defaults.stage_plan,
        seeder_map_chain_service: aggregate_defaults.seeder_map_chain_service,
    }
}

/// Optional field overrides for [`build_discovery_call_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DiscoveryCallPayloadOverrides {
    /// Optional replacement [`DiscoveryInvocationPayload`].
    pub invocation: Option<DiscoveryInvocationPayload>,
    /// Optional replacement prior stage [`DiscoveryCandidatePeerSet`] (`None` defaults to `None`).
    pub existing_peer_set: Option<Option<DiscoveryCandidatePeerSet>>,
}

/// Builds a valid [`DiscoveryCallPayload`] defaulting `invocation` via [`build_discovery_invocation_payload`] and `existing_peer_set` to `None`.
#[must_use]
pub fn build_discovery_call_payload(
    overrides: DiscoveryCallPayloadOverrides,
) -> DiscoveryCallPayload {
    DiscoveryCallPayload {
        invocation: overrides.invocation.unwrap_or_else(|| {
            build_discovery_invocation_payload(DiscoveryInvocationPayloadOverrides::default())
        }),
        existing_peer_set: overrides.existing_peer_set.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_discovery_output`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct DiscoveryOutputOverrides {
    /// Optional replacement stage-admitted [`DiscoveryCandidatePeerSet`].
    pub candidate_peer_set: Option<DiscoveryCandidatePeerSet>,
    /// Optional replacement [`DiscoveryAcceptedForms`].
    pub accepted_forms: Option<DiscoveryAcceptedForms>,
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

/// Builds a valid [`DiscoveryOutput`] composing defaults from [`build_discovery_accepted_forms`] and [`build_discovery_candidate_peer_set`] with `isolated_source_failures: None`.
#[must_use]
pub fn build_discovery_output(overrides: DiscoveryOutputOverrides) -> DiscoveryOutput {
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
    DiscoveryOutput {
        candidate_peer_set,
        accepted_forms,
        expected_object_root,
        succeeded_sources,
        isolated_source_failures: overrides.isolated_source_failures.unwrap_or(None),
        newly_admitted_count,
        duplicate_count: overrides.duplicate_count.unwrap_or(0),
        capacity_dropped_count: overrides.capacity_dropped_count.unwrap_or(0),
    }
}

/// Production-signature family-call function mock matching [`super::CallDiscoveryFn`].
pub fn mock_call_discovery<'a>(
    _deps: &'a DiscoveryCallDeps,
    _params: DiscoveryCallParams,
    _payload: DiscoveryCallPayload,
) -> DiscoveryCallFuture<'a> {
    Box::pin(std::future::ready(Ok(build_discovery_output(
        DiscoveryOutputOverrides::default(),
    ))))
}

/// Optional field overrides for [`build_discovery_contract_seed_query`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DiscoveryContractSeedQueryOverrides {
    /// Optional replacement [`DiscoveryLocatorQuery`].
    pub query: Option<DiscoveryLocatorQuery>,
    /// Optional replacement decoded primary [`SwarmLocatorView`].
    pub primary_locator_view: Option<SwarmLocatorView>,
    /// Optional replacement target [`MerkleRoot`].
    pub expected_object_root: Option<MerkleRoot>,
    /// Optional replacement [`DiscoveryMemberOutputForm`].
    pub expected_member_output_form: Option<DiscoveryMemberOutputForm>,
}

/// Builds a valid [`DiscoveryContractSeedQuery`] with decoded `primary_locator_view` and `expected_object_root` aligned to `query`.
#[must_use]
pub fn build_discovery_contract_seed_query(
    overrides: DiscoveryContractSeedQueryOverrides,
) -> DiscoveryContractSeedQuery {
    let query = overrides.query.unwrap_or_else(|| {
        build_discovery_locator_query(DiscoveryLocatorQueryOverrides::default())
    });
    let query_form = query.query_form();
    let primary_locator_view = overrides.primary_locator_view.unwrap_or_else(|| {
        query.locators()[0]
            .decode_receipt(DecodeSwarmLocatorParams {
                accepted_form: query_form.swarm_locator_form(),
            })
            .expect("built DiscoveryLocatorQuery primary locator decodes under query_form")
            .view
    });
    let expected_object_root = overrides
        .expected_object_root
        .unwrap_or_else(|| *primary_locator_view.target.object_root());
    let expected_member_output_form =
        overrides
            .expected_member_output_form
            .unwrap_or(DiscoveryMemberOutputForm::GlobalUnicast {
                source: DiscoveryIdentifier::Dht,
                scheme_id: query_form.scheme_id(),
                codec_kind: SwarmCodecKind::FieldFrame,
            });
    DiscoveryContractSeedQuery {
        query,
        primary_locator_view,
        expected_object_root,
        expected_member_output_form,
    }
}

/// Optional field overrides for [`build_seed_discovery_contract_query_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SeedDiscoveryContractQueryParamsOverrides {
    /// Optional replacement [`DiscoveryDeclaration`].
    pub declaration: Option<DiscoveryDeclaration>,
    /// Optional replacement [`DiscoveryStagePlanParams`].
    pub stage_plan: Option<DiscoveryStagePlanParams>,
}

/// Builds valid [`SeedDiscoveryContractQueryParams`] configuring a single-member stage plan aligned with `declaration.identifier()`.
#[must_use]
pub fn build_seed_discovery_contract_query_params(
    overrides: SeedDiscoveryContractQueryParamsOverrides,
) -> SeedDiscoveryContractQueryParams {
    let declaration = overrides
        .declaration
        .unwrap_or_else(|| build_discovery_declaration(DiscoveryDeclarationOverrides::default()));
    let member = declaration.identifier();
    let stage_plan = overrides.stage_plan.unwrap_or_else(|| {
        build_discovery_stage_plan_params(DiscoveryStagePlanParamsOverrides {
            configured_sources: Some(BTreeSet::from([member])),
            ..DiscoveryStagePlanParamsOverrides::default()
        })
    });
    SeedDiscoveryContractQueryParams {
        declaration,
        stage_plan,
    }
}

/// Optional field overrides for [`build_seed_discovery_contract_query_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SeedDiscoveryContractQueryPayloadOverrides {
    /// Optional replacement `Option<DiscoveryContractSeedQuery>`.
    pub seed_query: Option<Option<DiscoveryContractSeedQuery>>,
}

/// Builds a valid [`SeedDiscoveryContractQueryPayload`] defaulting to `Some(build_discovery_contract_seed_query(Default::default()))`.
#[must_use]
pub fn build_seed_discovery_contract_query_payload(
    overrides: SeedDiscoveryContractQueryPayloadOverrides,
) -> SeedDiscoveryContractQueryPayload {
    SeedDiscoveryContractQueryPayload {
        seed_query: overrides.seed_query.unwrap_or_else(|| {
            Some(build_discovery_contract_seed_query(
                DiscoveryContractSeedQueryOverrides::default(),
            ))
        }),
    }
}

/// Optional field overrides for [`build_seed_discovery_contract_query_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SeedDiscoveryContractQuerySuccessReturnOverrides {
    /// Optional replacement `seeded` flag.
    pub seeded: Option<bool>,
}

/// Builds a valid [`SeedDiscoveryContractQuerySuccessReturn`] defaulting `seeded` to `true`.
#[must_use]
pub fn build_seed_discovery_contract_query_success_return(
    overrides: SeedDiscoveryContractQuerySuccessReturnOverrides,
) -> SeedDiscoveryContractQuerySuccessReturn {
    SeedDiscoveryContractQuerySuccessReturn {
        seeded: overrides.seeded.unwrap_or(true),
    }
}

/// Optional overrides for [`build_noop_discovery_contract_fixture`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NoopDiscoveryContractFixtureOverrides;

/// Builds [`NoopDiscoveryContractFixture`].
#[must_use]
pub const fn build_noop_discovery_contract_fixture(
    _overrides: NoopDiscoveryContractFixtureOverrides,
) -> NoopDiscoveryContractFixture {
    NoopDiscoveryContractFixture
}
