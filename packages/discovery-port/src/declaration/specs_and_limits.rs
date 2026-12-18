//! Bounded candidate-limit types and infallible `from_spec` / `from_single_source_of_plan` constructors for [`super`].

use std::collections::BTreeSet;

use protocol_products::deployment_identity::SettlementTierIdentifier;
use protocol_products::swarm_locators::{
    CandidatePeerEndpointKind, SwarmCodecKind, SwarmLocatorForm,
};

use super::interface::{
    DeploymentScopedLocatorForm, DiscoveryAdmittedPeerPolicy, DiscoveryAggregatedCandidateLimit,
    DiscoveryAggregatedCandidateLimitConstructorParams,
    DiscoveryAggregatedCandidateLimitTryNewReturn, DiscoveryCandidatePeerSetForm,
    DiscoveryDeclaration, DiscoveryDeclarationError, DiscoveryDeclarationSpecParams,
    DiscoveryDeclaredMember, DiscoveryIdentifier, DiscoveryInnerServiceExpectation,
    DiscoveryLocatorQueryForm, DiscoveryPerSourceCandidateLimit,
    DiscoveryPerSourceCandidateLimitConstructorParams,
    DiscoveryPerSourceCandidateLimitTryNewReturn, DiscoveryStagePlanParams,
    DiscoveryStagePlanParamsConstructorParams, DiscoveryStagePlanParamsTryNewReturn,
    DiscoveryStagePlanSpecParams, MAX_AGGREGATED_CANDIDATE_PEERS, MAX_CANDIDATES_PER_SOURCE_LIMIT,
    MIN_CANDIDATES_PER_SOURCE_LIMIT, NonZeroU8AggregatedCandidateLimitParams,
    NonZeroU8PerSourceCandidateLimitParams, PerSourceAggregatedCandidateLimitParams,
    SeederMapInnerChainReadExpectation, SeederMapInnerChainReadExpectationSpecParams,
    SingleSourceDiscoveryStagePlanParams,
};

const fn widen_u8_to_usize(value: u8) -> usize {
    let mut le_bytes = [0_u8; std::mem::size_of::<usize>()];
    le_bytes[0] = value;
    usize::from_le_bytes(le_bytes)
}

impl DiscoveryPerSourceCandidateLimit {
    /// Minimum admitted per-source candidate ceiling (`1`).
    pub const MIN: Self = Self {
        limit: MIN_CANDIDATES_PER_SOURCE_LIMIT,
    };

    /// Maximum admitted per-source candidate ceiling (`256`).
    pub const MAX: Self = Self {
        limit: MAX_CANDIDATES_PER_SOURCE_LIMIT,
    };

    /// Projects the validated per-source candidate ceiling (`1..=256`).
    #[must_use]
    pub const fn get(self) -> usize {
        self.limit
    }

    /// Validates and constructs a per-source candidate limit within `1..=256`.
    pub fn try_new(
        params: DiscoveryPerSourceCandidateLimitConstructorParams,
    ) -> DiscoveryPerSourceCandidateLimitTryNewReturn {
        if params.limit < MIN_CANDIDATES_PER_SOURCE_LIMIT
            || params.limit > MAX_CANDIDATES_PER_SOURCE_LIMIT
        {
            return Err(DiscoveryDeclarationError::CandidateLimitOutOfBounds {
                actual_limit: params.limit,
                min_limit: MIN_CANDIDATES_PER_SOURCE_LIMIT,
                max_limit: MAX_CANDIDATES_PER_SOURCE_LIMIT,
            });
        }
        Ok(Self {
            limit: params.limit,
        })
    }

    /// Widens a `NonZeroU8` (`1..=255`) infallibly into [`DiscoveryPerSourceCandidateLimit`].
    #[must_use]
    pub const fn from_non_zero_u8(params: NonZeroU8PerSourceCandidateLimitParams) -> Self {
        Self {
            limit: widen_u8_to_usize(params.limit.get()),
        }
    }
}

impl DiscoveryAggregatedCandidateLimit {
    /// Minimum admitted aggregated candidate ceiling (`1`).
    pub const MIN: Self = Self { limit: 1 };

    /// Maximum admitted aggregated candidate ceiling (`1_280`).
    pub const MAX: Self = Self {
        limit: MAX_AGGREGATED_CANDIDATE_PEERS,
    };

    /// Projects the validated aggregated candidate ceiling (`1..=1_280`).
    #[must_use]
    pub const fn get(self) -> usize {
        self.limit
    }

    /// Validates and constructs an aggregated candidate limit within `1..=1_280`.
    pub fn try_new(
        params: DiscoveryAggregatedCandidateLimitConstructorParams,
    ) -> DiscoveryAggregatedCandidateLimitTryNewReturn {
        if params.limit < 1 || params.limit > MAX_AGGREGATED_CANDIDATE_PEERS {
            return Err(
                DiscoveryDeclarationError::AggregatedCandidateLimitOutOfBounds {
                    actual_limit: params.limit,
                    min_limit: 1,
                    max_limit: MAX_AGGREGATED_CANDIDATE_PEERS,
                },
            );
        }
        Ok(Self {
            limit: params.limit,
        })
    }

    /// Widens a [`DiscoveryPerSourceCandidateLimit`] (`1..=256`) infallibly into [`DiscoveryAggregatedCandidateLimit`].
    #[must_use]
    pub const fn from_per_source_limit(params: PerSourceAggregatedCandidateLimitParams) -> Self {
        Self {
            limit: params.per_source_limit.get(),
        }
    }

    /// Widens a `NonZeroU8` (`1..=255`) infallibly into [`DiscoveryAggregatedCandidateLimit`].
    #[must_use]
    pub const fn from_non_zero_u8(params: NonZeroU8AggregatedCandidateLimitParams) -> Self {
        Self {
            limit: widen_u8_to_usize(params.limit.get()),
        }
    }
}

impl SeederMapInnerChainReadExpectation {
    /// Constructs a Layer-2 `seeder_map` (`BS16@v2`, `BS20@v2`) `Deployment.locators` expectation infallibly from deployment-scoped descriptors and ensures `OverlayRelay` support.
    #[must_use]
    pub fn from_spec(params: SeederMapInnerChainReadExpectationSpecParams) -> Self {
        let mut expected_chain_locator_forms: BTreeSet<SwarmLocatorForm> = params
            .additional_chain_locator_forms
            .into_iter()
            .map(DeploymentScopedLocatorForm::to_swarm_locator_form)
            .collect();
        expected_chain_locator_forms
            .insert(params.primary_chain_locator_form.to_swarm_locator_form());

        let mut supported_endpoint_kinds = params.additional_endpoint_kinds;
        supported_endpoint_kinds.insert(CandidatePeerEndpointKind::OverlayRelay);

        Self {
            deployment_id_form: params.deployment_id_form,
            minimum_settlement_tier: params.minimum_settlement_tier,
            expected_chain_locator_forms,
            supported_endpoint_kinds,
        }
    }
}

impl DiscoveryDeclaration {
    /// Constructs a validated static `discovery-port` member declaration infallibly from typed member, form, codec, and candidate-limit specifications.
    #[must_use]
    pub fn from_spec(params: DiscoveryDeclarationSpecParams) -> Self {
        let (identifier, inner_service_expectation) = match params.member {
            DiscoveryDeclaredMember::Local => (
                DiscoveryIdentifier::Local,
                DiscoveryInnerServiceExpectation::None,
            ),
            DiscoveryDeclaredMember::Dht => (
                DiscoveryIdentifier::Dht,
                DiscoveryInnerServiceExpectation::None,
            ),
            DiscoveryDeclaredMember::Pex => (
                DiscoveryIdentifier::Pex,
                DiscoveryInnerServiceExpectation::None,
            ),
            DiscoveryDeclaredMember::Tracker => (
                DiscoveryIdentifier::Tracker,
                DiscoveryInnerServiceExpectation::None,
            ),
            DiscoveryDeclaredMember::SeederMap(expectation) => (
                DiscoveryIdentifier::SeederMap,
                DiscoveryInnerServiceExpectation::SeederMapChainLocators(expectation),
            ),
        };
        let mut accepted_query_forms = params.additional_accepted_query_forms;
        accepted_query_forms.insert(params.primary_accepted_query_form);

        let mut supported_output_codecs = params.additional_output_codecs;
        supported_output_codecs.insert(params.primary_output_codec);

        Self {
            identifier,
            accepted_query_forms,
            emission_policy: params.emission_policy,
            supported_output_codecs,
            max_candidates_per_query: params.max_candidates_per_query.get(),
            inner_service_expectation,
            effect_posture: params.effect_posture,
            crash_repetition: params.crash_repetition,
            can_raise_post_admission_failure: true,
        }
    }
}

impl DiscoveryStagePlanParams {
    /// Validates and constructs stage plan parameters for non-authoritative multi-source peer discovery.
    pub fn try_new(
        params: DiscoveryStagePlanParamsConstructorParams,
    ) -> DiscoveryStagePlanParamsTryNewReturn {
        if params.configured_sources.is_empty() {
            return Err(DiscoveryDeclarationError::EmptyConfiguredSources);
        }
        if params.max_candidates_per_source < MIN_CANDIDATES_PER_SOURCE_LIMIT
            || params.max_candidates_per_source > MAX_CANDIDATES_PER_SOURCE_LIMIT
        {
            return Err(DiscoveryDeclarationError::CandidateLimitOutOfBounds {
                actual_limit: params.max_candidates_per_source,
                min_limit: MIN_CANDIDATES_PER_SOURCE_LIMIT,
                max_limit: MAX_CANDIDATES_PER_SOURCE_LIMIT,
            });
        }
        if params.max_aggregated_candidates < 1
            || params.max_aggregated_candidates > MAX_AGGREGATED_CANDIDATE_PEERS
        {
            return Err(
                DiscoveryDeclarationError::AggregatedCandidateLimitOutOfBounds {
                    actual_limit: params.max_aggregated_candidates,
                    min_limit: 1,
                    max_limit: MAX_AGGREGATED_CANDIDATE_PEERS,
                },
            );
        }
        Ok(Self {
            configured_sources: params.configured_sources,
            admitted_peer_policy: params.admitted_peer_policy,
            output_codec_kind: params.output_codec_kind,
            max_candidates_per_source: params.max_candidates_per_source,
            max_aggregated_candidates: params.max_aggregated_candidates,
            minimum_seeder_map_settlement_tier: params.minimum_seeder_map_settlement_tier,
        })
    }

    /// Constructs stage plan parameters infallibly from primary-plus-additional `DiscoveryIdentifier`s and typed candidate limits.
    #[must_use]
    pub fn from_spec(params: DiscoveryStagePlanSpecParams) -> Self {
        let mut configured_sources = params.additional_sources;
        configured_sources.insert(params.primary_source);
        Self {
            configured_sources,
            admitted_peer_policy: params.admitted_peer_policy,
            output_codec_kind: params.output_codec_kind,
            max_candidates_per_source: params.max_candidates_per_source.get(),
            max_aggregated_candidates: params.max_aggregated_candidates.get(),
            minimum_seeder_map_settlement_tier: params.minimum_seeder_map_settlement_tier,
        }
    }

    /// Narrows a validated [`DiscoveryStagePlanParams`] infallibly to `{params.selected_source}` while preserving every policy, codec, ceiling, and settlement tier.
    #[must_use]
    pub fn from_single_source_of_plan(params: SingleSourceDiscoveryStagePlanParams) -> Self {
        Self {
            configured_sources: BTreeSet::from([params.selected_source]),
            admitted_peer_policy: params.base_plan.admitted_peer_policy,
            output_codec_kind: params.base_plan.output_codec_kind,
            max_candidates_per_source: params.base_plan.max_candidates_per_source,
            max_aggregated_candidates: params.base_plan.max_aggregated_candidates,
            minimum_seeder_map_settlement_tier: params.base_plan.minimum_seeder_map_settlement_tier,
        }
    }

    /// Borrows the non-empty configured [`DiscoveryIdentifier`] set.
    #[must_use]
    pub const fn configured_sources(&self) -> &BTreeSet<DiscoveryIdentifier> {
        &self.configured_sources
    }

    /// Returns the stage-admitted [`DiscoveryAdmittedPeerPolicy`].
    #[must_use]
    pub const fn admitted_peer_policy(&self) -> DiscoveryAdmittedPeerPolicy {
        self.admitted_peer_policy
    }

    /// Returns the stage output [`SwarmCodecKind`].
    #[must_use]
    pub const fn output_codec_kind(&self) -> SwarmCodecKind {
        self.output_codec_kind
    }

    /// Returns the per-source candidate ceiling (`1..=MAX_CANDIDATES_PER_SOURCE_LIMIT`).
    #[must_use]
    pub const fn max_candidates_per_source(&self) -> usize {
        self.max_candidates_per_source
    }

    /// Returns the aggregated multi-source candidate ceiling (`1..=MAX_AGGREGATED_CANDIDATE_PEERS`).
    #[must_use]
    pub const fn max_aggregated_candidates(&self) -> usize {
        self.max_aggregated_candidates
    }

    /// Returns the minimum required [`SettlementTierIdentifier`] when `SeederMap` is configured.
    #[must_use]
    pub const fn minimum_seeder_map_settlement_tier(&self) -> SettlementTierIdentifier {
        self.minimum_seeder_map_settlement_tier
    }

    /// Returns `true` when `identifier` belongs to `self.configured_sources`.
    #[must_use]
    pub fn includes_source(&self, identifier: DiscoveryIdentifier) -> bool {
        self.configured_sources.contains(&identifier)
    }

    /// Computes [`DiscoveryCandidatePeerSetForm`] inheriting `query_form.scheme_id()` from [`DiscoveryInputSlot`](super::interface::DiscoveryInputSlot)`::LocatorQuery`.
    #[must_use]
    pub const fn compute_stage_output_form(
        &self,
        query_form: DiscoveryLocatorQueryForm,
    ) -> DiscoveryCandidatePeerSetForm {
        DiscoveryCandidatePeerSetForm::from_stage_and_query(
            self.admitted_peer_policy,
            query_form,
            self.output_codec_kind,
        )
    }
}
