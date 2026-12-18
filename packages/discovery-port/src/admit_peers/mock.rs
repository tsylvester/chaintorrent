//! Reusable `test-support` `<Type>Overrides`, `build_<type>` builders, and `mock_admit_peers` standalone function mock for [`super`].

#![allow(clippy::expect_used)]

use protocol_products::merkle_commitment::{
    MerkleRoot, MerkleRootConstructorParamsOverrides, build_merkle_root,
};
use protocol_products::swarm_locators::{
    CandidatePeerForm, CandidatePeerProductConstructorParamsOverrides, CandidatePeerViewOverrides,
    DecodeSwarmLocatorParams, build_candidate_peer_product, build_candidate_peer_view,
};

use crate::declaration::{
    DiscoveryCandidatePeerSet, DiscoveryCandidatePeerSetOverrides, DiscoveryIdentifier,
    DiscoveryLocatorQuery, DiscoveryLocatorQueryOverrides, DiscoveryMemberCandidateBatch,
    DiscoveryMemberCandidateBatchOverrides, DiscoveryMemberOutputForm, DiscoveryStagePlanParams,
    DiscoveryStagePlanParamsOverrides, build_discovery_candidate_peer_set,
    build_discovery_locator_query, build_discovery_member_candidate_batch,
    build_discovery_stage_plan_params,
};

use super::interface::{
    AdmitPeersDeps, AdmitPeersParams, AdmitPeersPayload, AdmitPeersReturn, AdmitPeersSuccessReturn,
    ExpectedDiscoveryMemberOutputFormMap,
};

/// Optional overrides for [`build_admit_peers_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdmitPeersDepsOverrides;

/// Builds a valid fieldless [`AdmitPeersDeps`] collaborator slot.
#[must_use]
pub const fn build_admit_peers_deps(_overrides: AdmitPeersDepsOverrides) -> AdmitPeersDeps {
    AdmitPeersDeps
}

/// Optional field overrides for [`build_admit_peers_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AdmitPeersParamsOverrides {
    /// Optional replacement [`DiscoveryStagePlanParams`].
    pub stage_plan: Option<DiscoveryStagePlanParams>,
    /// Optional replacement [`ExpectedDiscoveryMemberOutputFormMap`].
    pub expected_member_forms: Option<ExpectedDiscoveryMemberOutputFormMap>,
}

/// Builds valid [`AdmitPeersParams`] defaulting to [`build_discovery_stage_plan_params`] and an unconstrained `expected_member_forms` map.
#[must_use]
pub fn build_admit_peers_params(overrides: AdmitPeersParamsOverrides) -> AdmitPeersParams {
    AdmitPeersParams {
        stage_plan: overrides.stage_plan.unwrap_or_else(|| {
            build_discovery_stage_plan_params(DiscoveryStagePlanParamsOverrides::default())
        }),
        expected_member_forms: overrides.expected_member_forms.unwrap_or_default(),
    }
}

/// Builds a default single-source `Dht` candidate batch aligned with `query`'s commitment scheme and primary target root when `query` decodes cleanly.
fn default_batches_for_query(query: &DiscoveryLocatorQuery) -> Vec<DiscoveryMemberCandidateBatch> {
    let query_form = query.query_form();
    let Some(primary) = query.locators().first() else {
        return vec![build_discovery_member_candidate_batch(
            DiscoveryMemberCandidateBatchOverrides::default(),
        )];
    };
    let Ok(decoded_primary) = primary.decode_receipt(DecodeSwarmLocatorParams {
        accepted_form: query_form.swarm_locator_form(),
    }) else {
        return vec![build_discovery_member_candidate_batch(
            DiscoveryMemberCandidateBatchOverrides::default(),
        )];
    };
    let expected_root = *decoded_primary.view.target.object_root();
    let output_form = DiscoveryMemberOutputForm::GlobalUnicast {
        source: DiscoveryIdentifier::Dht,
        scheme_id: query_form.scheme_id(),
        codec_kind: query_form.codec_kind(),
    };
    let candidate_form = CandidatePeerForm::GlobalUnicastAdmitted {
        scheme_id: query_form.scheme_id(),
        codec_kind: query_form.codec_kind(),
    };
    let candidate = build_candidate_peer_product(CandidatePeerProductConstructorParamsOverrides {
        form: Some(candidate_form),
        view: Some(build_candidate_peer_view(CandidatePeerViewOverrides {
            source_id: Some(DiscoveryIdentifier::Dht.source_id()),
            object_root: Some(expected_root),
            endpoint: None,
        })),
    });
    vec![build_discovery_member_candidate_batch(
        DiscoveryMemberCandidateBatchOverrides {
            output_form: Some(output_form),
            candidates: Some(vec![candidate]),
        },
    )]
}

/// Optional field overrides for [`build_admit_peers_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AdmitPeersPayloadOverrides {
    /// Optional replacement [`DiscoveryLocatorQuery`].
    pub query: Option<DiscoveryLocatorQuery>,
    /// Optional replacement prior stage [`DiscoveryCandidatePeerSet`] (`None` defaults to `None`).
    pub existing_peer_set: Option<Option<DiscoveryCandidatePeerSet>>,
    /// Optional replacement arrival-ordered [`DiscoveryMemberCandidateBatch`] sequence.
    pub batches: Option<Vec<DiscoveryMemberCandidateBatch>>,
}

/// Builds a valid [`AdmitPeersPayload`] with scheme- and root-consistent query and candidate-batch defaults.
#[must_use]
pub fn build_admit_peers_payload(overrides: AdmitPeersPayloadOverrides) -> AdmitPeersPayload {
    let query = overrides.query.unwrap_or_else(|| {
        build_discovery_locator_query(DiscoveryLocatorQueryOverrides::default())
    });
    let batches = overrides
        .batches
        .unwrap_or_else(|| default_batches_for_query(&query));
    AdmitPeersPayload {
        query,
        existing_peer_set: overrides.existing_peer_set.unwrap_or(None),
        batches,
    }
}

/// Optional field overrides for [`build_admit_peers_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AdmitPeersSuccessReturnOverrides {
    /// Optional replacement stage-admitted [`DiscoveryCandidatePeerSet`].
    pub candidate_peer_set: Option<DiscoveryCandidatePeerSet>,
    /// Optional replacement authenticated target [`MerkleRoot`].
    pub expected_object_root: Option<MerkleRoot>,
    /// Optional replacement `newly_admitted_count`.
    pub newly_admitted_count: Option<usize>,
    /// Optional replacement `duplicate_count`.
    pub duplicate_count: Option<usize>,
    /// Optional replacement `capacity_dropped_count`.
    pub capacity_dropped_count: Option<usize>,
}

/// Builds a valid [`AdmitPeersSuccessReturn`] with conserved candidate counts matching `candidate_peer_set`.
#[must_use]
pub fn build_admit_peers_success_return(
    overrides: AdmitPeersSuccessReturnOverrides,
) -> AdmitPeersSuccessReturn {
    let candidate_peer_set = overrides.candidate_peer_set.unwrap_or_else(|| {
        build_discovery_candidate_peer_set(DiscoveryCandidatePeerSetOverrides::default())
    });
    let expected_object_root = overrides.expected_object_root.unwrap_or_else(|| {
        build_merkle_root(MerkleRootConstructorParamsOverrides {
            scheme_id: Some(candidate_peer_set.output_form().scheme_id()),
            bytes: None,
        })
    });
    let newly_admitted_count = overrides
        .newly_admitted_count
        .unwrap_or_else(|| candidate_peer_set.candidates().len());
    AdmitPeersSuccessReturn {
        candidate_peer_set,
        expected_object_root,
        newly_admitted_count,
        duplicate_count: overrides.duplicate_count.unwrap_or(0),
        capacity_dropped_count: overrides.capacity_dropped_count.unwrap_or(0),
    }
}

/// Production-signature standalone function mock matching [`super::AdmitPeersFn`].
pub fn mock_admit_peers(
    _deps: &AdmitPeersDeps,
    _params: AdmitPeersParams,
    _payload: AdmitPeersPayload,
) -> AdmitPeersReturn {
    Ok(build_admit_peers_success_return(
        AdmitPeersSuccessReturnOverrides::default(),
    ))
}
