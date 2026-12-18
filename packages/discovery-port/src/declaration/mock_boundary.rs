//! Reusable `test-support` `<Type>Overrides` and `build_<type>` builders for boundary query, invocation, member-batch, and candidate-set structs in [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKey, StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use protocol_products::merkle_commitment::{
    MerkleRootConstructorParamsOverrides, build_merkle_root,
};
use protocol_products::swarm_locators::{
    CandidatePeerForm, CandidatePeerProduct, CandidatePeerProductConstructorParamsOverrides,
    CandidatePeerViewOverrides, DiscoverySourceId, SwarmLocatorProduct,
    SwarmLocatorProductConstructorParamsOverrides, build_candidate_peer_product,
    build_candidate_peer_view, build_swarm_locator_product,
};

use super::interface::{
    DiscoveryCandidatePeerSet, DiscoveryCandidatePeerSetConstructorParams,
    DiscoveryCandidatePeerSetForm, DiscoveryIdentifier, DiscoveryInvocationEnvelope,
    DiscoveryInvocationPayload, DiscoveryLocatorQuery, DiscoveryLocatorQueryConstructorParams,
    DiscoveryLocatorQueryForm, DiscoveryMemberCandidateBatch,
    DiscoveryMemberCandidateBatchConstructorParams, DiscoveryMemberOutputForm,
    EmptyDiscoveryCandidatePeerSetParams, EmptyDiscoveryMemberCandidateBatchParams,
    SingleDiscoveryLocatorQueryParams, SingleDiscoveryMemberCandidateBatchParams,
};
use super::mock::{DEFAULT_CANDIDATE_SET_FORM, DEFAULT_MEMBER_OUTPUT_FORM, DEFAULT_QUERY_FORM};

pub(super) fn default_candidate_for_form_and_source(
    form: CandidatePeerForm,
    source_id: DiscoverySourceId,
) -> CandidatePeerProduct {
    let object_root = build_merkle_root(MerkleRootConstructorParamsOverrides {
        scheme_id: Some(form.scheme_id()),
        bytes: None,
    });
    let view = build_candidate_peer_view(CandidatePeerViewOverrides {
        source_id: Some(source_id),
        object_root: Some(object_root),
        endpoint: None,
    });
    build_candidate_peer_product(CandidatePeerProductConstructorParamsOverrides {
        form: Some(form),
        view: Some(view),
    })
}

/// Optional field overrides for [`build_discovery_locator_query_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct DiscoveryLocatorQueryConstructorParamsOverrides {
    pub query_form: Option<DiscoveryLocatorQueryForm>,
    pub locators: Option<Vec<SwarmLocatorProduct>>,
}

/// Builds valid [`DiscoveryLocatorQueryConstructorParams`] whose primary locator matches `query_form`.
#[must_use]
pub fn build_discovery_locator_query_constructor_params(
    overrides: DiscoveryLocatorQueryConstructorParamsOverrides,
) -> DiscoveryLocatorQueryConstructorParams {
    let query_form = overrides.query_form.unwrap_or(DEFAULT_QUERY_FORM);
    let locators = overrides.locators.unwrap_or_else(|| {
        vec![build_swarm_locator_product(
            SwarmLocatorProductConstructorParamsOverrides {
                form: Some(query_form.swarm_locator_form()),
                view: None,
            },
        )]
    });
    DiscoveryLocatorQueryConstructorParams {
        query_form,
        locators,
    }
}

/// Optional field overrides for [`build_single_discovery_locator_query_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct SingleDiscoveryLocatorQueryParamsOverrides {
    pub locator: Option<SwarmLocatorProduct>,
}

/// Builds valid [`SingleDiscoveryLocatorQueryParams`] defaulting to `DEFAULT_QUERY_FORM`.
#[must_use]
pub fn build_single_discovery_locator_query_params(
    overrides: SingleDiscoveryLocatorQueryParamsOverrides,
) -> SingleDiscoveryLocatorQueryParams {
    SingleDiscoveryLocatorQueryParams {
        locator: overrides.locator.unwrap_or_else(|| {
            build_swarm_locator_product(SwarmLocatorProductConstructorParamsOverrides {
                form: Some(DEFAULT_QUERY_FORM.swarm_locator_form()),
                view: None,
            })
        }),
    }
}

/// Optional field overrides for [`build_discovery_locator_query`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct DiscoveryLocatorQueryOverrides {
    pub query_form: Option<DiscoveryLocatorQueryForm>,
    pub locators: Option<Vec<SwarmLocatorProduct>>,
}

/// Builds a valid [`DiscoveryLocatorQuery`] via [`DiscoveryLocatorQuery::try_new`].
#[must_use]
pub fn build_discovery_locator_query(
    overrides: DiscoveryLocatorQueryOverrides,
) -> DiscoveryLocatorQuery {
    DiscoveryLocatorQuery::try_new(build_discovery_locator_query_constructor_params(
        DiscoveryLocatorQueryConstructorParamsOverrides {
            query_form: overrides.query_form,
            locators: overrides.locators,
        },
    ))
    .expect("built DiscoveryLocatorQueryConstructorParams satisfy DiscoveryLocatorQuery invariants")
}

/// Optional field overrides for [`build_discovery_invocation_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct DiscoveryInvocationPayloadOverrides {
    pub idempotency_key: Option<StageIdempotencyKey>,
    pub envelope: Option<DiscoveryInvocationEnvelope>,
}

/// Builds a valid [`DiscoveryInvocationPayload`] defaulting to a `Fresh` locator query.
#[must_use]
pub fn build_discovery_invocation_payload(
    overrides: DiscoveryInvocationPayloadOverrides,
) -> DiscoveryInvocationPayload {
    DiscoveryInvocationPayload {
        idempotency_key: overrides.idempotency_key.unwrap_or_else(|| {
            build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default())
        }),
        envelope: overrides.envelope.unwrap_or_else(|| {
            DiscoveryInvocationEnvelope::Fresh(build_discovery_locator_query(
                DiscoveryLocatorQueryOverrides::default(),
            ))
        }),
    }
}

/// Optional field overrides for [`build_discovery_member_candidate_batch_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct DiscoveryMemberCandidateBatchConstructorParamsOverrides {
    pub output_form: Option<DiscoveryMemberOutputForm>,
    pub candidates: Option<Vec<CandidatePeerProduct>>,
}

/// Builds valid [`DiscoveryMemberCandidateBatchConstructorParams`] matching `output_form`.
#[must_use]
pub fn build_discovery_member_candidate_batch_constructor_params(
    overrides: DiscoveryMemberCandidateBatchConstructorParamsOverrides,
) -> DiscoveryMemberCandidateBatchConstructorParams {
    let output_form = overrides.output_form.unwrap_or(DEFAULT_MEMBER_OUTPUT_FORM);
    let candidates = overrides.candidates.unwrap_or_else(|| {
        vec![default_candidate_for_form_and_source(
            output_form.candidate_peer_form(),
            output_form.source_id(),
        )]
    });
    DiscoveryMemberCandidateBatchConstructorParams {
        output_form,
        candidates,
    }
}

/// Optional field overrides for [`build_empty_discovery_member_candidate_batch_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EmptyDiscoveryMemberCandidateBatchParamsOverrides {
    pub output_form: Option<DiscoveryMemberOutputForm>,
}

/// Builds valid [`EmptyDiscoveryMemberCandidateBatchParams`] defaulting to `DEFAULT_MEMBER_OUTPUT_FORM`.
#[must_use]
pub fn build_empty_discovery_member_candidate_batch_params(
    overrides: EmptyDiscoveryMemberCandidateBatchParamsOverrides,
) -> EmptyDiscoveryMemberCandidateBatchParams {
    EmptyDiscoveryMemberCandidateBatchParams {
        output_form: overrides.output_form.unwrap_or(DEFAULT_MEMBER_OUTPUT_FORM),
    }
}

/// Optional field overrides for [`build_single_discovery_member_candidate_batch_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct SingleDiscoveryMemberCandidateBatchParamsOverrides {
    pub source: Option<DiscoveryIdentifier>,
    pub candidate: Option<CandidatePeerProduct>,
}

/// Builds valid [`SingleDiscoveryMemberCandidateBatchParams`] tagged with `source`.
#[must_use]
pub fn build_single_discovery_member_candidate_batch_params(
    overrides: SingleDiscoveryMemberCandidateBatchParamsOverrides,
) -> SingleDiscoveryMemberCandidateBatchParams {
    let source = overrides.source.unwrap_or(DiscoveryIdentifier::Dht);
    let candidate = overrides.candidate.unwrap_or_else(|| {
        default_candidate_for_form_and_source(
            DEFAULT_MEMBER_OUTPUT_FORM.candidate_peer_form(),
            source.source_id(),
        )
    });
    SingleDiscoveryMemberCandidateBatchParams { source, candidate }
}

/// Optional field overrides for [`build_discovery_member_candidate_batch`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct DiscoveryMemberCandidateBatchOverrides {
    pub output_form: Option<DiscoveryMemberOutputForm>,
    pub candidates: Option<Vec<CandidatePeerProduct>>,
}

/// Builds a valid [`DiscoveryMemberCandidateBatch`] via [`DiscoveryMemberCandidateBatch::try_new`].
#[must_use]
pub fn build_discovery_member_candidate_batch(
    overrides: DiscoveryMemberCandidateBatchOverrides,
) -> DiscoveryMemberCandidateBatch {
    DiscoveryMemberCandidateBatch::try_new(
        build_discovery_member_candidate_batch_constructor_params(
            DiscoveryMemberCandidateBatchConstructorParamsOverrides {
                output_form: overrides.output_form,
                candidates: overrides.candidates,
            },
        ),
    )
    .expect("built DiscoveryMemberCandidateBatchConstructorParams satisfy DiscoveryMemberCandidateBatch invariants")
}

/// Optional field overrides for [`build_discovery_candidate_peer_set_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct DiscoveryCandidatePeerSetConstructorParamsOverrides {
    pub output_form: Option<DiscoveryCandidatePeerSetForm>,
    pub contributing_sources: Option<BTreeSet<DiscoveryIdentifier>>,
    pub candidates: Option<Vec<CandidatePeerProduct>>,
}

/// Builds valid [`DiscoveryCandidatePeerSetConstructorParams`] matching `output_form`.
#[must_use]
pub fn build_discovery_candidate_peer_set_constructor_params(
    overrides: DiscoveryCandidatePeerSetConstructorParamsOverrides,
) -> DiscoveryCandidatePeerSetConstructorParams {
    let output_form = overrides.output_form.unwrap_or(DEFAULT_CANDIDATE_SET_FORM);
    let contributing_sources = overrides
        .contributing_sources
        .unwrap_or_else(|| BTreeSet::from([DiscoveryIdentifier::Dht]));
    let default_source = contributing_sources
        .iter()
        .next()
        .copied()
        .map_or(DiscoverySourceId::Dht, DiscoveryIdentifier::source_id);
    let candidates = overrides.candidates.unwrap_or_else(|| {
        vec![default_candidate_for_form_and_source(
            output_form.candidate_peer_form(),
            default_source,
        )]
    });
    DiscoveryCandidatePeerSetConstructorParams {
        output_form,
        contributing_sources,
        candidates,
    }
}

/// Optional field overrides for [`build_empty_discovery_candidate_peer_set_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EmptyDiscoveryCandidatePeerSetParamsOverrides {
    pub output_form: Option<DiscoveryCandidatePeerSetForm>,
}

/// Builds valid [`EmptyDiscoveryCandidatePeerSetParams`] defaulting to `DEFAULT_CANDIDATE_SET_FORM`.
#[must_use]
pub fn build_empty_discovery_candidate_peer_set_params(
    overrides: EmptyDiscoveryCandidatePeerSetParamsOverrides,
) -> EmptyDiscoveryCandidatePeerSetParams {
    EmptyDiscoveryCandidatePeerSetParams {
        output_form: overrides.output_form.unwrap_or(DEFAULT_CANDIDATE_SET_FORM),
    }
}

/// Optional field overrides for [`build_discovery_candidate_peer_set`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct DiscoveryCandidatePeerSetOverrides {
    pub output_form: Option<DiscoveryCandidatePeerSetForm>,
    pub contributing_sources: Option<BTreeSet<DiscoveryIdentifier>>,
    pub candidates: Option<Vec<CandidatePeerProduct>>,
}

/// Builds a valid [`DiscoveryCandidatePeerSet`] via [`DiscoveryCandidatePeerSet::try_new`].
#[must_use]
pub fn build_discovery_candidate_peer_set(
    overrides: DiscoveryCandidatePeerSetOverrides,
) -> DiscoveryCandidatePeerSet {
    DiscoveryCandidatePeerSet::try_new(build_discovery_candidate_peer_set_constructor_params(
        DiscoveryCandidatePeerSetConstructorParamsOverrides {
            output_form: overrides.output_form,
            contributing_sources: overrides.contributing_sources,
            candidates: overrides.candidates,
        },
    ))
    .expect("built DiscoveryCandidatePeerSetConstructorParams satisfy DiscoveryCandidatePeerSet invariants")
}
