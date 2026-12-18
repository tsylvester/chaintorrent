//! Reusable `test-support` `<Type>Overrides` and `build_<type>` builders for [`super`] owned structs and constructor-parameter structs.

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;
use std::num::NonZeroU8;

use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, SettlementTierIdentifier,
};
use protocol_products::merkle_commitment::CommitmentSchemeId;
use protocol_products::swarm_locators::{
    CandidatePeerEndpointKind, CandidatePeerPolicy, SwarmCodecKind, SwarmLocatorForm,
    SwarmLocatorKind,
};

use super::interface::{
    ComputeMemberOutputFormParams, DeploymentScopedLocatorForm, DiscoveryAdmittedPeerPolicy,
    DiscoveryAggregatedCandidateLimit, DiscoveryAggregatedCandidateLimitConstructorParams,
    DiscoveryCandidatePeerSetForm, DiscoveryCrashRepetition, DiscoveryDeclaration,
    DiscoveryDeclarationConstructorParams, DiscoveryDeclarationSpecParams, DiscoveryDeclaredMember,
    DiscoveryEffectPosture, DiscoveryIdentifier, DiscoveryInnerServiceExpectation,
    DiscoveryLocatorQueryForm, DiscoveryMemberOutputForm, DiscoveryPerSourceCandidateLimit,
    DiscoveryPerSourceCandidateLimitConstructorParams, DiscoveryStagePlanParams,
    DiscoveryStagePlanParamsConstructorParams, DiscoveryStagePlanSpecParams,
    MAX_AGGREGATED_CANDIDATE_PEERS, MAX_CANDIDATES_PER_SOURCE_LIMIT,
    NonZeroU8AggregatedCandidateLimitParams, NonZeroU8PerSourceCandidateLimitParams,
    PerSourceAggregatedCandidateLimitParams, SeederMapInnerChainReadExpectation,
    SeederMapInnerChainReadExpectationConstructorParams,
    SeederMapInnerChainReadExpectationSpecParams, SingleSourceDiscoveryStagePlanParams,
};

pub use super::mock_boundary::{
    DiscoveryCandidatePeerSetConstructorParamsOverrides, DiscoveryCandidatePeerSetOverrides,
    DiscoveryInvocationPayloadOverrides, DiscoveryLocatorQueryConstructorParamsOverrides,
    DiscoveryLocatorQueryOverrides, DiscoveryMemberCandidateBatchConstructorParamsOverrides,
    DiscoveryMemberCandidateBatchOverrides, EmptyDiscoveryCandidatePeerSetParamsOverrides,
    EmptyDiscoveryMemberCandidateBatchParamsOverrides, SingleDiscoveryLocatorQueryParamsOverrides,
    SingleDiscoveryMemberCandidateBatchParamsOverrides, build_discovery_candidate_peer_set,
    build_discovery_candidate_peer_set_constructor_params, build_discovery_invocation_payload,
    build_discovery_locator_query, build_discovery_locator_query_constructor_params,
    build_discovery_member_candidate_batch,
    build_discovery_member_candidate_batch_constructor_params,
    build_empty_discovery_candidate_peer_set_params,
    build_empty_discovery_member_candidate_batch_params,
    build_single_discovery_locator_query_params,
    build_single_discovery_member_candidate_batch_params,
};
pub use super::mock_proptest::{
    arb_discovery_candidate_peer_set_for_form, arb_discovery_locator_query_for_form,
    arb_discovery_member_candidate_batch_for_form, build_discovery_candidate_peer_set_form_samples,
    build_discovery_locator_query_form_samples,
    build_discovery_member_candidate_batch_form_samples,
};

pub(super) const DEFAULT_QUERY_FORM: DiscoveryLocatorQueryForm =
    DiscoveryLocatorQueryForm::RootOnly {
        locator_kind: SwarmLocatorKind::BitTorrentV1,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };

const DEFAULT_DEPLOYMENT_SCOPED_LOCATOR_FORM: DeploymentScopedLocatorForm =
    DeploymentScopedLocatorForm::DeploymentCiphertext {
        locator_kind: SwarmLocatorKind::BitTorrentV1,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
    };

const DEFAULT_CHAIN_LOCATOR_FORM: SwarmLocatorForm =
    SwarmLocatorForm::BitTorrentV1DeploymentCiphertext {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };

pub(super) const DEFAULT_MEMBER_OUTPUT_FORM: DiscoveryMemberOutputForm =
    DiscoveryMemberOutputForm::GlobalUnicast {
        source: DiscoveryIdentifier::Dht,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };

pub(super) const DEFAULT_CANDIDATE_SET_FORM: DiscoveryCandidatePeerSetForm =
    DiscoveryCandidatePeerSetForm::GlobalUnicast {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };

/// Optional field overrides for [`build_discovery_per_source_candidate_limit_constructor_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DiscoveryPerSourceCandidateLimitConstructorParamsOverrides {
    pub limit: Option<usize>,
}

/// Builds valid [`DiscoveryPerSourceCandidateLimitConstructorParams`] defaulting to `MAX_CANDIDATES_PER_SOURCE_LIMIT`.
#[must_use]
pub fn build_discovery_per_source_candidate_limit_constructor_params(
    overrides: DiscoveryPerSourceCandidateLimitConstructorParamsOverrides,
) -> DiscoveryPerSourceCandidateLimitConstructorParams {
    DiscoveryPerSourceCandidateLimitConstructorParams {
        limit: overrides.limit.unwrap_or(MAX_CANDIDATES_PER_SOURCE_LIMIT),
    }
}

/// Optional field overrides for [`build_non_zero_u8_per_source_candidate_limit_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NonZeroU8PerSourceCandidateLimitParamsOverrides {
    pub limit: Option<NonZeroU8>,
}

/// Builds valid [`NonZeroU8PerSourceCandidateLimitParams`] defaulting to `NonZeroU8::MAX` (`255`).
#[must_use]
pub fn build_non_zero_u8_per_source_candidate_limit_params(
    overrides: NonZeroU8PerSourceCandidateLimitParamsOverrides,
) -> NonZeroU8PerSourceCandidateLimitParams {
    NonZeroU8PerSourceCandidateLimitParams {
        limit: overrides.limit.unwrap_or(NonZeroU8::MAX),
    }
}

/// Optional field overrides for [`build_discovery_per_source_candidate_limit`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DiscoveryPerSourceCandidateLimitOverrides {
    pub limit: Option<usize>,
}

/// Builds a valid [`DiscoveryPerSourceCandidateLimit`] via [`DiscoveryPerSourceCandidateLimit::try_new`].
#[must_use]
pub fn build_discovery_per_source_candidate_limit(
    overrides: DiscoveryPerSourceCandidateLimitOverrides,
) -> DiscoveryPerSourceCandidateLimit {
    DiscoveryPerSourceCandidateLimit::try_new(
        build_discovery_per_source_candidate_limit_constructor_params(
            DiscoveryPerSourceCandidateLimitConstructorParamsOverrides {
                limit: overrides.limit,
            },
        ),
    )
    .expect("built DiscoveryPerSourceCandidateLimitConstructorParams satisfy 1..=256 bounds")
}

/// Optional field overrides for [`build_discovery_aggregated_candidate_limit_constructor_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DiscoveryAggregatedCandidateLimitConstructorParamsOverrides {
    pub limit: Option<usize>,
}

/// Builds valid [`DiscoveryAggregatedCandidateLimitConstructorParams`] defaulting to `MAX_AGGREGATED_CANDIDATE_PEERS`.
#[must_use]
pub fn build_discovery_aggregated_candidate_limit_constructor_params(
    overrides: DiscoveryAggregatedCandidateLimitConstructorParamsOverrides,
) -> DiscoveryAggregatedCandidateLimitConstructorParams {
    DiscoveryAggregatedCandidateLimitConstructorParams {
        limit: overrides.limit.unwrap_or(MAX_AGGREGATED_CANDIDATE_PEERS),
    }
}

/// Optional field overrides for [`build_per_source_aggregated_candidate_limit_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PerSourceAggregatedCandidateLimitParamsOverrides {
    pub per_source_limit: Option<DiscoveryPerSourceCandidateLimit>,
}

/// Builds valid [`PerSourceAggregatedCandidateLimitParams`] defaulting to `DiscoveryPerSourceCandidateLimit::MAX`.
#[must_use]
pub fn build_per_source_aggregated_candidate_limit_params(
    overrides: PerSourceAggregatedCandidateLimitParamsOverrides,
) -> PerSourceAggregatedCandidateLimitParams {
    PerSourceAggregatedCandidateLimitParams {
        per_source_limit: overrides
            .per_source_limit
            .unwrap_or(DiscoveryPerSourceCandidateLimit::MAX),
    }
}

/// Optional field overrides for [`build_non_zero_u8_aggregated_candidate_limit_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NonZeroU8AggregatedCandidateLimitParamsOverrides {
    pub limit: Option<NonZeroU8>,
}

/// Builds valid [`NonZeroU8AggregatedCandidateLimitParams`] defaulting to `NonZeroU8::MAX` (`255`).
#[must_use]
pub fn build_non_zero_u8_aggregated_candidate_limit_params(
    overrides: NonZeroU8AggregatedCandidateLimitParamsOverrides,
) -> NonZeroU8AggregatedCandidateLimitParams {
    NonZeroU8AggregatedCandidateLimitParams {
        limit: overrides.limit.unwrap_or(NonZeroU8::MAX),
    }
}

/// Optional field overrides for [`build_discovery_aggregated_candidate_limit`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DiscoveryAggregatedCandidateLimitOverrides {
    pub limit: Option<usize>,
}

/// Builds a valid [`DiscoveryAggregatedCandidateLimit`] via [`DiscoveryAggregatedCandidateLimit::try_new`].
#[must_use]
pub fn build_discovery_aggregated_candidate_limit(
    overrides: DiscoveryAggregatedCandidateLimitOverrides,
) -> DiscoveryAggregatedCandidateLimit {
    DiscoveryAggregatedCandidateLimit::try_new(
        build_discovery_aggregated_candidate_limit_constructor_params(
            DiscoveryAggregatedCandidateLimitConstructorParamsOverrides {
                limit: overrides.limit,
            },
        ),
    )
    .expect("built DiscoveryAggregatedCandidateLimitConstructorParams satisfy 1..=1280 bounds")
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

/// Optional field overrides for [`build_seeder_map_inner_chain_read_expectation_spec_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SeederMapInnerChainReadExpectationSpecParamsOverrides {
    pub deployment_id_form: Option<DeploymentIdFormDescriptor>,
    pub minimum_settlement_tier: Option<SettlementTierIdentifier>,
    pub primary_chain_locator_form: Option<DeploymentScopedLocatorForm>,
    pub additional_chain_locator_forms: Option<BTreeSet<DeploymentScopedLocatorForm>>,
    pub additional_endpoint_kinds: Option<BTreeSet<CandidatePeerEndpointKind>>,
}

/// Builds valid [`SeederMapInnerChainReadExpectationSpecParams`] with deployment-scoped defaults.
#[must_use]
pub fn build_seeder_map_inner_chain_read_expectation_spec_params(
    overrides: SeederMapInnerChainReadExpectationSpecParamsOverrides,
) -> SeederMapInnerChainReadExpectationSpecParams {
    SeederMapInnerChainReadExpectationSpecParams {
        deployment_id_form: overrides
            .deployment_id_form
            .unwrap_or(DeploymentIdFormDescriptor::CanonicalBytes64),
        minimum_settlement_tier: overrides
            .minimum_settlement_tier
            .unwrap_or(SettlementTierIdentifier::Soft),
        primary_chain_locator_form: overrides
            .primary_chain_locator_form
            .unwrap_or(DEFAULT_DEPLOYMENT_SCOPED_LOCATOR_FORM),
        additional_chain_locator_forms: overrides
            .additional_chain_locator_forms
            .unwrap_or_default(),
        additional_endpoint_kinds: overrides.additional_endpoint_kinds.unwrap_or_default(),
    }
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

/// Optional field overrides for [`build_discovery_declaration_spec_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DiscoveryDeclarationSpecParamsOverrides {
    pub member: Option<DiscoveryDeclaredMember>,
    pub primary_accepted_query_form: Option<DiscoveryLocatorQueryForm>,
    pub additional_accepted_query_forms: Option<BTreeSet<DiscoveryLocatorQueryForm>>,
    pub emission_policy: Option<CandidatePeerPolicy>,
    pub primary_output_codec: Option<SwarmCodecKind>,
    pub additional_output_codecs: Option<BTreeSet<SwarmCodecKind>>,
    pub max_candidates_per_query: Option<DiscoveryPerSourceCandidateLimit>,
    pub effect_posture: Option<DiscoveryEffectPosture>,
    pub crash_repetition: Option<DiscoveryCrashRepetition>,
}

/// Builds valid [`DiscoveryDeclarationSpecParams`] defaulting to `DiscoveryDeclaredMember::Dht`.
#[must_use]
pub fn build_discovery_declaration_spec_params(
    overrides: DiscoveryDeclarationSpecParamsOverrides,
) -> DiscoveryDeclarationSpecParams {
    DiscoveryDeclarationSpecParams {
        member: overrides.member.unwrap_or(DiscoveryDeclaredMember::Dht),
        primary_accepted_query_form: overrides
            .primary_accepted_query_form
            .unwrap_or(DEFAULT_QUERY_FORM),
        additional_accepted_query_forms: overrides
            .additional_accepted_query_forms
            .unwrap_or_default(),
        emission_policy: overrides
            .emission_policy
            .unwrap_or(CandidatePeerPolicy::GlobalUnicastAdmitted),
        primary_output_codec: overrides
            .primary_output_codec
            .unwrap_or(SwarmCodecKind::FieldFrame),
        additional_output_codecs: overrides
            .additional_output_codecs
            .unwrap_or_else(|| BTreeSet::from([SwarmCodecKind::EvmAbi])),
        max_candidates_per_query: overrides
            .max_candidates_per_query
            .unwrap_or(DiscoveryPerSourceCandidateLimit::MAX),
        effect_posture: overrides
            .effect_posture
            .unwrap_or(DiscoveryEffectPosture::ReadOnlyNonIrreversible),
        crash_repetition: overrides
            .crash_repetition
            .unwrap_or(DiscoveryCrashRepetition::SafeIdempotentRetry),
    }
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

/// Optional field overrides for [`build_discovery_stage_plan_spec_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DiscoveryStagePlanSpecParamsOverrides {
    pub primary_source: Option<DiscoveryIdentifier>,
    pub additional_sources: Option<BTreeSet<DiscoveryIdentifier>>,
    pub admitted_peer_policy: Option<DiscoveryAdmittedPeerPolicy>,
    pub output_codec_kind: Option<SwarmCodecKind>,
    pub max_candidates_per_source: Option<DiscoveryPerSourceCandidateLimit>,
    pub max_aggregated_candidates: Option<DiscoveryAggregatedCandidateLimit>,
    pub minimum_seeder_map_settlement_tier: Option<SettlementTierIdentifier>,
}

/// Builds valid [`DiscoveryStagePlanSpecParams`] with multi-source non-authoritative defaults.
#[must_use]
pub fn build_discovery_stage_plan_spec_params(
    overrides: DiscoveryStagePlanSpecParamsOverrides,
) -> DiscoveryStagePlanSpecParams {
    DiscoveryStagePlanSpecParams {
        primary_source: overrides.primary_source.unwrap_or(DiscoveryIdentifier::Dht),
        additional_sources: overrides.additional_sources.unwrap_or_else(|| {
            BTreeSet::from([DiscoveryIdentifier::Tracker, DiscoveryIdentifier::SeederMap])
        }),
        admitted_peer_policy: overrides
            .admitted_peer_policy
            .unwrap_or(DiscoveryAdmittedPeerPolicy::GlobalUnicast),
        output_codec_kind: overrides
            .output_codec_kind
            .unwrap_or(SwarmCodecKind::FieldFrame),
        max_candidates_per_source: overrides
            .max_candidates_per_source
            .unwrap_or(DiscoveryPerSourceCandidateLimit::MAX),
        max_aggregated_candidates: overrides
            .max_aggregated_candidates
            .unwrap_or(DiscoveryAggregatedCandidateLimit::MAX),
        minimum_seeder_map_settlement_tier: overrides
            .minimum_seeder_map_settlement_tier
            .unwrap_or(SettlementTierIdentifier::Soft),
    }
}

/// Optional field overrides for [`build_single_source_discovery_stage_plan_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SingleSourceDiscoveryStagePlanParamsOverrides {
    pub base_plan: Option<DiscoveryStagePlanParams>,
    pub selected_source: Option<DiscoveryIdentifier>,
}

/// Builds valid [`SingleSourceDiscoveryStagePlanParams`] narrowing `base_plan` to `selected_source`.
#[must_use]
pub fn build_single_source_discovery_stage_plan_params(
    overrides: SingleSourceDiscoveryStagePlanParamsOverrides,
) -> SingleSourceDiscoveryStagePlanParams {
    SingleSourceDiscoveryStagePlanParams {
        base_plan: overrides.base_plan.unwrap_or_else(|| {
            build_discovery_stage_plan_params(DiscoveryStagePlanParamsOverrides::default())
        }),
        selected_source: overrides
            .selected_source
            .unwrap_or(DiscoveryIdentifier::Dht),
    }
}
