//! Reusable `test-support` `<Type>Overrides` and `build_<type>` builders for [`super`] owned structs and constructor-parameter structs.

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKey, StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, SettlementTierIdentifier,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleRootConstructorParamsOverrides, build_merkle_root,
};
use protocol_products::swarm_locators::{
    CandidatePeerEndpointKind, CandidatePeerForm, CandidatePeerPolicy, CandidatePeerProduct,
    CandidatePeerProductConstructorParamsOverrides, CandidatePeerViewOverrides, DiscoverySourceId,
    SwarmCodecKind, SwarmLocatorForm, SwarmLocatorKind, SwarmLocatorProduct,
    SwarmLocatorProductConstructorParamsOverrides, build_candidate_peer_product,
    build_candidate_peer_view, build_swarm_locator_product,
};

use super::interface::{
    ComputeMemberOutputFormParams, DiscoveryAdmittedPeerPolicy, DiscoveryCandidatePeerSet,
    DiscoveryCandidatePeerSetConstructorParams, DiscoveryCandidatePeerSetForm,
    DiscoveryCrashRepetition, DiscoveryDeclaration, DiscoveryDeclarationConstructorParams,
    DiscoveryEffectPosture, DiscoveryIdentifier, DiscoveryInnerServiceExpectation,
    DiscoveryInvocationEnvelope, DiscoveryInvocationPayload, DiscoveryLocatorQuery,
    DiscoveryLocatorQueryConstructorParams, DiscoveryLocatorQueryForm,
    DiscoveryMemberCandidateBatch, DiscoveryMemberCandidateBatchConstructorParams,
    DiscoveryMemberOutputForm, DiscoveryStagePlanParams, DiscoveryStagePlanParamsConstructorParams,
    MAX_AGGREGATED_CANDIDATE_PEERS, MAX_CANDIDATES_PER_SOURCE_LIMIT,
    SeederMapInnerChainReadExpectation, SeederMapInnerChainReadExpectationConstructorParams,
};

const DEFAULT_QUERY_FORM: DiscoveryLocatorQueryForm = DiscoveryLocatorQueryForm::RootOnly {
    locator_kind: SwarmLocatorKind::BitTorrentV1,
    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
    codec_kind: SwarmCodecKind::FieldFrame,
};

const DEFAULT_CHAIN_LOCATOR_FORM: SwarmLocatorForm =
    SwarmLocatorForm::BitTorrentV1DeploymentCiphertext {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };

const DEFAULT_MEMBER_OUTPUT_FORM: DiscoveryMemberOutputForm =
    DiscoveryMemberOutputForm::GlobalUnicast {
        source: DiscoveryIdentifier::Dht,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };

const DEFAULT_CANDIDATE_SET_FORM: DiscoveryCandidatePeerSetForm =
    DiscoveryCandidatePeerSetForm::GlobalUnicast {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };

fn default_candidate_for_form_and_source(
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

/// Optional field overrides for [`build_seeder_map_inner_chain_read_expectation_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SeederMapInnerChainReadExpectationConstructorParamsOverrides {
    pub deployment_id_form: Option<DeploymentIdFormDescriptor>,
    pub minimum_settlement_tier: Option<SettlementTierIdentifier>,
    pub expected_chain_locator_forms: Option<BTreeSet<SwarmLocatorForm>>,
    pub supported_endpoint_kinds: Option<BTreeSet<CandidatePeerEndpointKind>>,
}

/// Builds valid [`SeederMapInnerChainReadExpectationConstructorParams`] with deployment-scoped and `OverlayRelay` defaults.
#[must_use]
pub fn build_seeder_map_inner_chain_read_expectation_constructor_params(
    overrides: SeederMapInnerChainReadExpectationConstructorParamsOverrides,
) -> SeederMapInnerChainReadExpectationConstructorParams {
    SeederMapInnerChainReadExpectationConstructorParams {
        deployment_id_form: overrides
            .deployment_id_form
            .unwrap_or(DeploymentIdFormDescriptor::CanonicalBytes64),
        minimum_settlement_tier: overrides
            .minimum_settlement_tier
            .unwrap_or(SettlementTierIdentifier::Soft),
        expected_chain_locator_forms: overrides
            .expected_chain_locator_forms
            .unwrap_or_else(|| BTreeSet::from([DEFAULT_CHAIN_LOCATOR_FORM])),
        supported_endpoint_kinds: overrides
            .supported_endpoint_kinds
            .unwrap_or_else(|| BTreeSet::from([CandidatePeerEndpointKind::OverlayRelay])),
    }
}

/// Optional field overrides for [`build_seeder_map_inner_chain_read_expectation`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SeederMapInnerChainReadExpectationOverrides {
    pub deployment_id_form: Option<DeploymentIdFormDescriptor>,
    pub minimum_settlement_tier: Option<SettlementTierIdentifier>,
    pub expected_chain_locator_forms: Option<BTreeSet<SwarmLocatorForm>>,
    pub supported_endpoint_kinds: Option<BTreeSet<CandidatePeerEndpointKind>>,
}

/// Builds a valid [`SeederMapInnerChainReadExpectation`] via [`SeederMapInnerChainReadExpectation::try_new`].
#[must_use]
pub fn build_seeder_map_inner_chain_read_expectation(
    overrides: SeederMapInnerChainReadExpectationOverrides,
) -> SeederMapInnerChainReadExpectation {
    SeederMapInnerChainReadExpectation::try_new(
        build_seeder_map_inner_chain_read_expectation_constructor_params(
            SeederMapInnerChainReadExpectationConstructorParamsOverrides {
                deployment_id_form: overrides.deployment_id_form,
                minimum_settlement_tier: overrides.minimum_settlement_tier,
                expected_chain_locator_forms: overrides.expected_chain_locator_forms,
                supported_endpoint_kinds: overrides.supported_endpoint_kinds,
            },
        ),
    )
    .expect("built SeederMapInnerChainReadExpectationConstructorParams satisfy BS16 and BS20 invariants")
}

/// Optional field overrides for [`build_compute_member_output_form_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ComputeMemberOutputFormParamsOverrides {
    pub query_form: Option<DiscoveryLocatorQueryForm>,
    pub output_codec_kind: Option<SwarmCodecKind>,
}

/// Builds valid [`ComputeMemberOutputFormParams`] matching default declaration query forms and codecs.
#[must_use]
pub fn build_compute_member_output_form_params(
    overrides: ComputeMemberOutputFormParamsOverrides,
) -> ComputeMemberOutputFormParams {
    ComputeMemberOutputFormParams {
        query_form: overrides.query_form.unwrap_or(DEFAULT_QUERY_FORM),
        output_codec_kind: overrides
            .output_codec_kind
            .unwrap_or(SwarmCodecKind::FieldFrame),
    }
}

/// Optional field overrides for [`build_discovery_declaration_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DiscoveryDeclarationConstructorParamsOverrides {
    pub identifier: Option<DiscoveryIdentifier>,
    pub accepted_query_forms: Option<BTreeSet<DiscoveryLocatorQueryForm>>,
    pub emission_policy: Option<CandidatePeerPolicy>,
    pub supported_output_codecs: Option<BTreeSet<SwarmCodecKind>>,
    pub max_candidates_per_query: Option<usize>,
    pub inner_service_expectation: Option<DiscoveryInnerServiceExpectation>,
    pub effect_posture: Option<DiscoveryEffectPosture>,
    pub crash_repetition: Option<DiscoveryCrashRepetition>,
    pub can_raise_post_admission_failure: Option<bool>,
}

/// Builds valid [`DiscoveryDeclarationConstructorParams`], pairing `SeederMap` with a default chain-read expectation when omitted.
#[must_use]
pub fn build_discovery_declaration_constructor_params(
    overrides: DiscoveryDeclarationConstructorParamsOverrides,
) -> DiscoveryDeclarationConstructorParams {
    let identifier = overrides.identifier.unwrap_or(DiscoveryIdentifier::Dht);
    let inner_service_expectation =
        overrides
            .inner_service_expectation
            .unwrap_or_else(|| match identifier {
                DiscoveryIdentifier::Local
                | DiscoveryIdentifier::Dht
                | DiscoveryIdentifier::Pex
                | DiscoveryIdentifier::Tracker => DiscoveryInnerServiceExpectation::None,
                DiscoveryIdentifier::SeederMap => {
                    DiscoveryInnerServiceExpectation::SeederMapChainLocators(
                        build_seeder_map_inner_chain_read_expectation(
                            SeederMapInnerChainReadExpectationOverrides::default(),
                        ),
                    )
                }
            });
    DiscoveryDeclarationConstructorParams {
        identifier,
        accepted_query_forms: overrides
            .accepted_query_forms
            .unwrap_or_else(|| BTreeSet::from([DEFAULT_QUERY_FORM])),
        emission_policy: overrides
            .emission_policy
            .unwrap_or(CandidatePeerPolicy::GlobalUnicastAdmitted),
        supported_output_codecs: overrides.supported_output_codecs.unwrap_or_else(|| {
            BTreeSet::from([SwarmCodecKind::FieldFrame, SwarmCodecKind::EvmAbi])
        }),
        max_candidates_per_query: overrides
            .max_candidates_per_query
            .unwrap_or(MAX_CANDIDATES_PER_SOURCE_LIMIT),
        inner_service_expectation,
        effect_posture: overrides
            .effect_posture
            .unwrap_or(DiscoveryEffectPosture::ReadOnlyNonIrreversible),
        crash_repetition: overrides
            .crash_repetition
            .unwrap_or(DiscoveryCrashRepetition::SafeIdempotentRetry),
        can_raise_post_admission_failure: overrides
            .can_raise_post_admission_failure
            .unwrap_or(true),
    }
}

/// Optional field overrides for [`build_discovery_declaration`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DiscoveryDeclarationOverrides {
    pub identifier: Option<DiscoveryIdentifier>,
    pub accepted_query_forms: Option<BTreeSet<DiscoveryLocatorQueryForm>>,
    pub emission_policy: Option<CandidatePeerPolicy>,
    pub supported_output_codecs: Option<BTreeSet<SwarmCodecKind>>,
    pub max_candidates_per_query: Option<usize>,
    pub inner_service_expectation: Option<DiscoveryInnerServiceExpectation>,
    pub effect_posture: Option<DiscoveryEffectPosture>,
    pub crash_repetition: Option<DiscoveryCrashRepetition>,
    pub can_raise_post_admission_failure: Option<bool>,
}

/// Builds a valid [`DiscoveryDeclaration`] via [`DiscoveryDeclaration::try_new`].
#[must_use]
pub fn build_discovery_declaration(
    overrides: DiscoveryDeclarationOverrides,
) -> DiscoveryDeclaration {
    DiscoveryDeclaration::try_new(build_discovery_declaration_constructor_params(
        DiscoveryDeclarationConstructorParamsOverrides {
            identifier: overrides.identifier,
            accepted_query_forms: overrides.accepted_query_forms,
            emission_policy: overrides.emission_policy,
            supported_output_codecs: overrides.supported_output_codecs,
            max_candidates_per_query: overrides.max_candidates_per_query,
            inner_service_expectation: overrides.inner_service_expectation,
            effect_posture: overrides.effect_posture,
            crash_repetition: overrides.crash_repetition,
            can_raise_post_admission_failure: overrides.can_raise_post_admission_failure,
        },
    ))
    .expect("built DiscoveryDeclarationConstructorParams satisfy DiscoveryDeclaration invariants")
}

/// Optional field overrides for [`build_discovery_stage_plan_params_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DiscoveryStagePlanParamsConstructorParamsOverrides {
    pub configured_sources: Option<BTreeSet<DiscoveryIdentifier>>,
    pub admitted_peer_policy: Option<DiscoveryAdmittedPeerPolicy>,
    pub output_codec_kind: Option<SwarmCodecKind>,
    pub max_candidates_per_source: Option<usize>,
    pub max_aggregated_candidates: Option<usize>,
    pub minimum_seeder_map_settlement_tier: Option<SettlementTierIdentifier>,
}

/// Builds valid [`DiscoveryStagePlanParamsConstructorParams`] with multi-source non-authoritative defaults.
#[must_use]
pub fn build_discovery_stage_plan_params_constructor_params(
    overrides: DiscoveryStagePlanParamsConstructorParamsOverrides,
) -> DiscoveryStagePlanParamsConstructorParams {
    DiscoveryStagePlanParamsConstructorParams {
        configured_sources: overrides.configured_sources.unwrap_or_else(|| {
            BTreeSet::from([
                DiscoveryIdentifier::Dht,
                DiscoveryIdentifier::Tracker,
                DiscoveryIdentifier::SeederMap,
            ])
        }),
        admitted_peer_policy: overrides
            .admitted_peer_policy
            .unwrap_or(DiscoveryAdmittedPeerPolicy::GlobalUnicast),
        output_codec_kind: overrides
            .output_codec_kind
            .unwrap_or(SwarmCodecKind::FieldFrame),
        max_candidates_per_source: overrides
            .max_candidates_per_source
            .unwrap_or(MAX_CANDIDATES_PER_SOURCE_LIMIT),
        max_aggregated_candidates: overrides
            .max_aggregated_candidates
            .unwrap_or(MAX_AGGREGATED_CANDIDATE_PEERS),
        minimum_seeder_map_settlement_tier: overrides
            .minimum_seeder_map_settlement_tier
            .unwrap_or(SettlementTierIdentifier::Soft),
    }
}

/// Optional field overrides for [`build_discovery_stage_plan_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DiscoveryStagePlanParamsOverrides {
    pub configured_sources: Option<BTreeSet<DiscoveryIdentifier>>,
    pub admitted_peer_policy: Option<DiscoveryAdmittedPeerPolicy>,
    pub output_codec_kind: Option<SwarmCodecKind>,
    pub max_candidates_per_source: Option<usize>,
    pub max_aggregated_candidates: Option<usize>,
    pub minimum_seeder_map_settlement_tier: Option<SettlementTierIdentifier>,
}

/// Builds a valid [`DiscoveryStagePlanParams`] via [`DiscoveryStagePlanParams::try_new`].
#[must_use]
pub fn build_discovery_stage_plan_params(
    overrides: DiscoveryStagePlanParamsOverrides,
) -> DiscoveryStagePlanParams {
    DiscoveryStagePlanParams::try_new(build_discovery_stage_plan_params_constructor_params(
        DiscoveryStagePlanParamsConstructorParamsOverrides {
            configured_sources: overrides.configured_sources,
            admitted_peer_policy: overrides.admitted_peer_policy,
            output_codec_kind: overrides.output_codec_kind,
            max_candidates_per_source: overrides.max_candidates_per_source,
            max_aggregated_candidates: overrides.max_aggregated_candidates,
            minimum_seeder_map_settlement_tier: overrides.minimum_seeder_map_settlement_tier,
        },
    ))
    .expect("built DiscoveryStagePlanParamsConstructorParams satisfy DiscoveryStagePlanParams invariants")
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
