//! Unit tests proving bounded candidate limits and infallible `from_spec` / `from_single_source_of_plan` constructors for [`super`].

use std::collections::BTreeSet;
use std::num::NonZeroU8;

use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, ParameterSetDigestFormDescriptor, SettlementTierIdentifier,
};
use protocol_products::merkle_commitment::CommitmentSchemeId;
use protocol_products::swarm_locators::{
    CandidatePeerEndpointKind, CandidatePeerPolicy, SwarmCodecKind, SwarmLocatorKind,
};

use super::{
    DeploymentScopedLocatorForm, DiscoveryAdmittedPeerPolicy, DiscoveryAggregatedCandidateLimit,
    DiscoveryAggregatedCandidateLimitConstructorParamsOverrides,
    DiscoveryAggregatedCandidateLimitOverrides, DiscoveryCrashRepetition, DiscoveryDeclaration,
    DiscoveryDeclarationError, DiscoveryDeclarationSpecParamsOverrides, DiscoveryDeclaredMember,
    DiscoveryEffectPosture, DiscoveryIdentifier, DiscoveryInnerServiceExpectation,
    DiscoveryLocatorQueryForm, DiscoveryPerSourceCandidateLimit,
    DiscoveryPerSourceCandidateLimitConstructorParamsOverrides,
    DiscoveryPerSourceCandidateLimitOverrides, DiscoveryStagePlanParams,
    DiscoveryStagePlanSpecParamsOverrides, MAX_AGGREGATED_CANDIDATE_PEERS,
    MAX_CANDIDATES_PER_SOURCE_LIMIT, MIN_CANDIDATES_PER_SOURCE_LIMIT,
    NonZeroU8AggregatedCandidateLimitParamsOverrides,
    NonZeroU8PerSourceCandidateLimitParamsOverrides,
    PerSourceAggregatedCandidateLimitParamsOverrides, SeederMapInnerChainReadExpectation,
    SeederMapInnerChainReadExpectationSpecParamsOverrides,
    SingleSourceDiscoveryStagePlanParamsOverrides, build_discovery_aggregated_candidate_limit,
    build_discovery_aggregated_candidate_limit_constructor_params,
    build_discovery_declaration_spec_params, build_discovery_per_source_candidate_limit,
    build_discovery_per_source_candidate_limit_constructor_params,
    build_discovery_stage_plan_spec_params, build_non_zero_u8_aggregated_candidate_limit_params,
    build_non_zero_u8_per_source_candidate_limit_params,
    build_per_source_aggregated_candidate_limit_params,
    build_seeder_map_inner_chain_read_expectation_spec_params,
    build_single_source_discovery_stage_plan_params,
};

/// Covers: SW-02@v2, BRANCH-CANDIDATE-LIMIT-TRY-NEW-OUT-OF-BOUNDS, BRANCH-CANDIDATE-LIMIT-VALID-AND-INFALLIBLE
/// Contract: DiscoveryPerSourceCandidateLimit and DiscoveryAggregatedCandidateLimit refuse 0 and >MAX values in try_new while admitting in-bounds values and widening MIN, MAX, NonZeroU8, and per-source limits infallibly.
/// Arrange: out-of-bounds parameter sets (0, 257, 1281), boundary in-bounds parameter sets (1, 256, 1280), NonZeroU8::MIN (1) and NonZeroU8::MAX (255), and a 256 per-source limit.
/// Act: invoke try_new, from_non_zero_u8, and from_per_source_limit, and query MIN.get(), MAX.get(), and get().
/// Assert: out-of-bounds calls return exact CandidateLimitOutOfBounds and AggregatedCandidateLimitOutOfBounds errors, and valid/infallible limits return exact bounded usize values via get().
#[test]
fn candidate_limits_refuse_out_of_bounds_values_and_widen_valid_and_infallible_inputs() {
    // Arrange
    let per_zero = build_discovery_per_source_candidate_limit_constructor_params(
        DiscoveryPerSourceCandidateLimitConstructorParamsOverrides { limit: Some(0) },
    );
    let per_high = build_discovery_per_source_candidate_limit_constructor_params(
        DiscoveryPerSourceCandidateLimitConstructorParamsOverrides { limit: Some(257) },
    );
    let per_min_params = build_discovery_per_source_candidate_limit_constructor_params(
        DiscoveryPerSourceCandidateLimitConstructorParamsOverrides { limit: Some(1) },
    );
    let per_max_params = build_discovery_per_source_candidate_limit_constructor_params(
        DiscoveryPerSourceCandidateLimitConstructorParamsOverrides { limit: Some(256) },
    );

    let agg_zero = build_discovery_aggregated_candidate_limit_constructor_params(
        DiscoveryAggregatedCandidateLimitConstructorParamsOverrides { limit: Some(0) },
    );
    let agg_high = build_discovery_aggregated_candidate_limit_constructor_params(
        DiscoveryAggregatedCandidateLimitConstructorParamsOverrides { limit: Some(1_281) },
    );
    let agg_min_params = build_discovery_aggregated_candidate_limit_constructor_params(
        DiscoveryAggregatedCandidateLimitConstructorParamsOverrides { limit: Some(1) },
    );
    let agg_max_params = build_discovery_aggregated_candidate_limit_constructor_params(
        DiscoveryAggregatedCandidateLimitConstructorParamsOverrides { limit: Some(1_280) },
    );

    let per_nz_min_params = build_non_zero_u8_per_source_candidate_limit_params(
        NonZeroU8PerSourceCandidateLimitParamsOverrides {
            limit: Some(NonZeroU8::MIN),
        },
    );
    let per_nz_max_params = build_non_zero_u8_per_source_candidate_limit_params(
        NonZeroU8PerSourceCandidateLimitParamsOverrides {
            limit: Some(NonZeroU8::MAX),
        },
    );
    let agg_nz_min_params = build_non_zero_u8_aggregated_candidate_limit_params(
        NonZeroU8AggregatedCandidateLimitParamsOverrides {
            limit: Some(NonZeroU8::MIN),
        },
    );
    let agg_nz_max_params = build_non_zero_u8_aggregated_candidate_limit_params(
        NonZeroU8AggregatedCandidateLimitParamsOverrides {
            limit: Some(NonZeroU8::MAX),
        },
    );
    let agg_from_per_params = build_per_source_aggregated_candidate_limit_params(
        PerSourceAggregatedCandidateLimitParamsOverrides {
            per_source_limit: Some(build_discovery_per_source_candidate_limit(
                DiscoveryPerSourceCandidateLimitOverrides { limit: Some(200) },
            )),
        },
    );

    // Act
    let per_zero_res = DiscoveryPerSourceCandidateLimit::try_new(per_zero);
    let per_high_res = DiscoveryPerSourceCandidateLimit::try_new(per_high);
    let per_min_res = DiscoveryPerSourceCandidateLimit::try_new(per_min_params);
    let per_max_res = DiscoveryPerSourceCandidateLimit::try_new(per_max_params);
    let agg_zero_res = DiscoveryAggregatedCandidateLimit::try_new(agg_zero);
    let agg_high_res = DiscoveryAggregatedCandidateLimit::try_new(agg_high);
    let agg_min_res = DiscoveryAggregatedCandidateLimit::try_new(agg_min_params);
    let agg_max_res = DiscoveryAggregatedCandidateLimit::try_new(agg_max_params);

    let per_nz_min = DiscoveryPerSourceCandidateLimit::from_non_zero_u8(per_nz_min_params);
    let per_nz_max = DiscoveryPerSourceCandidateLimit::from_non_zero_u8(per_nz_max_params);
    let agg_nz_min = DiscoveryAggregatedCandidateLimit::from_non_zero_u8(agg_nz_min_params);
    let agg_nz_max = DiscoveryAggregatedCandidateLimit::from_non_zero_u8(agg_nz_max_params);
    let agg_from_per =
        DiscoveryAggregatedCandidateLimit::from_per_source_limit(agg_from_per_params);

    // Assert
    assert_eq!(
        per_zero_res,
        Err(DiscoveryDeclarationError::CandidateLimitOutOfBounds {
            actual_limit: 0,
            min_limit: MIN_CANDIDATES_PER_SOURCE_LIMIT,
            max_limit: MAX_CANDIDATES_PER_SOURCE_LIMIT,
        })
    );
    assert_eq!(
        per_high_res,
        Err(DiscoveryDeclarationError::CandidateLimitOutOfBounds {
            actual_limit: 257,
            min_limit: MIN_CANDIDATES_PER_SOURCE_LIMIT,
            max_limit: MAX_CANDIDATES_PER_SOURCE_LIMIT,
        })
    );
    assert_eq!(
        agg_zero_res,
        Err(
            DiscoveryDeclarationError::AggregatedCandidateLimitOutOfBounds {
                actual_limit: 0,
                min_limit: 1,
                max_limit: MAX_AGGREGATED_CANDIDATE_PEERS,
            }
        )
    );
    assert_eq!(
        agg_high_res,
        Err(
            DiscoveryDeclarationError::AggregatedCandidateLimitOutOfBounds {
                actual_limit: 1_281,
                min_limit: 1,
                max_limit: MAX_AGGREGATED_CANDIDATE_PEERS,
            }
        )
    );
    assert_eq!(per_min_res, Ok(DiscoveryPerSourceCandidateLimit::MIN));
    assert_eq!(per_max_res, Ok(DiscoveryPerSourceCandidateLimit::MAX));
    assert_eq!(agg_min_res, Ok(DiscoveryAggregatedCandidateLimit::MIN));
    assert_eq!(agg_max_res, Ok(DiscoveryAggregatedCandidateLimit::MAX));
    assert_eq!(DiscoveryPerSourceCandidateLimit::MIN.get(), 1);
    assert_eq!(DiscoveryPerSourceCandidateLimit::MAX.get(), 256);
    assert_eq!(DiscoveryAggregatedCandidateLimit::MIN.get(), 1);
    assert_eq!(DiscoveryAggregatedCandidateLimit::MAX.get(), 1_280);
    assert_eq!(per_nz_min.get(), 1);
    assert_eq!(per_nz_max.get(), 255);
    assert_eq!(agg_nz_min.get(), 1);
    assert_eq!(agg_nz_max.get(), 255);
    assert_eq!(agg_from_per.get(), 200);
} // candidate_limits_refuse_out_of_bounds_values_and_widen_valid_and_infallible_inputs

/// Covers: BS16@v2, BS20@v2, BRANCH-SEEDER-MAP-CHAIN-READ-FROM-SPEC
/// Contract: SeederMapInnerChainReadExpectation::from_spec widens primary and additional DeploymentScopedLocatorForm entries into non-empty deployment-scoped SwarmLocatorForm sets and always includes CandidatePeerEndpointKind::OverlayRelay.
/// Arrange: a DeploymentCiphertext primary form, a DeploymentSidecar additional form, Hard settlement tier, and additional_endpoint_kinds containing only Ipv4.
/// Act: construct SeederMapInnerChainReadExpectation via from_spec and inspect all accessors.
/// Assert: expected_chain_locator_forms contains both widened deployment-scoped SwarmLocatorForm entries and supported_endpoint_kinds contains both Ipv4 and OverlayRelay.
#[test]
fn seeder_map_chain_read_expectation_from_spec_widens_deployment_forms_and_guarantees_overlay_relay()
 {
    // Arrange
    let primary_scoped = DeploymentScopedLocatorForm::DeploymentCiphertext {
        locator_kind: SwarmLocatorKind::BitTorrentV1,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
    };
    let additional_scoped = DeploymentScopedLocatorForm::DeploymentSidecar {
        locator_kind: SwarmLocatorKind::MerkleStreamNative,
        scheme_id: CommitmentSchemeId::Blake3Bao1k,
        codec_kind: SwarmCodecKind::EvmAbi,
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        parameter_set_digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
    };
    let spec_params = build_seeder_map_inner_chain_read_expectation_spec_params(
        SeederMapInnerChainReadExpectationSpecParamsOverrides {
            minimum_settlement_tier: Some(SettlementTierIdentifier::Hard),
            primary_chain_locator_form: Some(primary_scoped),
            additional_chain_locator_forms: Some(BTreeSet::from([additional_scoped])),
            additional_endpoint_kinds: Some(BTreeSet::from([CandidatePeerEndpointKind::Ipv4])),
            ..Default::default()
        },
    );

    // Act
    let expectation = SeederMapInnerChainReadExpectation::from_spec(spec_params);

    // Assert
    assert_eq!(
        expectation.deployment_id_form(),
        DeploymentIdFormDescriptor::CanonicalBytes64
    );
    assert_eq!(
        expectation.minimum_settlement_tier(),
        SettlementTierIdentifier::Hard
    );
    assert_eq!(
        expectation.expected_chain_locator_forms(),
        &BTreeSet::from([
            primary_scoped.to_swarm_locator_form(),
            additional_scoped.to_swarm_locator_form(),
        ])
    );
    assert_eq!(
        expectation.supported_endpoint_kinds(),
        &BTreeSet::from([
            CandidatePeerEndpointKind::Ipv4,
            CandidatePeerEndpointKind::OverlayRelay,
        ])
    );
} // seeder_map_chain_read_expectation_from_spec_widens_deployment_forms_and_guarantees_overlay_relay

/// Covers: SW-02@v2, BS16@v2, BS20@v2, BRANCH-DECLARATION-FROM-SPEC
/// Contract: DiscoveryDeclaration::from_spec constructs invariant-compliant declarations for Local, Dht, Pex, Tracker (with DiscoveryInnerServiceExpectation::None) and SeederMap (with SeederMapChainLocators), merging primary and additional query forms and output codecs and enabling post-admission failures.
/// Arrange: all five DiscoveryDeclaredMember variants, two distinct query forms, FieldFrame primary codec with empty and EvmAbi additional codecs, and a 96-candidate per-source limit.
/// Act: invoke DiscoveryDeclaration::from_spec across all five declared member variants and read every accessor.
/// Assert: Local, Dht, Pex, and Tracker carry None inner expectations, SeederMap carries SeederMapChainLocators(expectation), query forms and codecs equal the merged non-empty sets, max_candidates_per_query() == 96, and can_raise_post_admission_failure() == true.
#[test]
fn discovery_declaration_from_spec_constructs_valid_member_declarations_for_every_declared_member()
{
    // Arrange
    let expectation = SeederMapInnerChainReadExpectation::from_spec(
        build_seeder_map_inner_chain_read_expectation_spec_params(
            SeederMapInnerChainReadExpectationSpecParamsOverrides::default(),
        ),
    );
    let primary_query = DiscoveryLocatorQueryForm::ALL[0];
    let secondary_query = DiscoveryLocatorQueryForm::ALL[8];
    let limit_96 =
        build_discovery_per_source_candidate_limit(DiscoveryPerSourceCandidateLimitOverrides {
            limit: Some(96),
        });
    let non_seeder_members = [
        (DiscoveryDeclaredMember::Local, DiscoveryIdentifier::Local),
        (DiscoveryDeclaredMember::Dht, DiscoveryIdentifier::Dht),
        (DiscoveryDeclaredMember::Pex, DiscoveryIdentifier::Pex),
        (
            DiscoveryDeclaredMember::Tracker,
            DiscoveryIdentifier::Tracker,
        ),
    ];

    // Act
    let seeder_decl = DiscoveryDeclaration::from_spec(build_discovery_declaration_spec_params(
        DiscoveryDeclarationSpecParamsOverrides {
            member: Some(DiscoveryDeclaredMember::SeederMap(expectation.clone())),
            primary_accepted_query_form: Some(primary_query),
            additional_accepted_query_forms: Some(BTreeSet::from([secondary_query])),
            emission_policy: Some(CandidatePeerPolicy::GlobalUnicastAdmitted),
            primary_output_codec: Some(SwarmCodecKind::FieldFrame),
            additional_output_codecs: Some(BTreeSet::new()),
            max_candidates_per_query: Some(limit_96),
            effect_posture: Some(DiscoveryEffectPosture::ReadOnlyNonIrreversible),
            crash_repetition: Some(DiscoveryCrashRepetition::SafeIdempotentRetry),
        },
    ));

    // Assert
    for (declared_member, expected_id) in non_seeder_members {
        let decl = DiscoveryDeclaration::from_spec(build_discovery_declaration_spec_params(
            DiscoveryDeclarationSpecParamsOverrides {
                member: Some(declared_member),
                max_candidates_per_query: Some(limit_96),
                ..Default::default()
            },
        ));
        assert_eq!(decl.identifier(), expected_id);
        assert_eq!(
            decl.inner_service_expectation(),
            &DiscoveryInnerServiceExpectation::None
        );
        assert_eq!(decl.max_candidates_per_query(), 96);
        assert!(decl.can_raise_post_admission_failure());
    }
    assert_eq!(seeder_decl.identifier(), DiscoveryIdentifier::SeederMap);
    assert_eq!(
        seeder_decl.accepted_query_forms(),
        &BTreeSet::from([primary_query, secondary_query])
    );
    assert_eq!(
        seeder_decl.supported_output_codecs(),
        &BTreeSet::from([SwarmCodecKind::FieldFrame])
    );
    assert_eq!(
        seeder_decl.inner_service_expectation(),
        &DiscoveryInnerServiceExpectation::SeederMapChainLocators(expectation)
    );
    assert_eq!(seeder_decl.max_candidates_per_query(), 96);
    assert!(seeder_decl.can_raise_post_admission_failure());
} // discovery_declaration_from_spec_constructs_valid_member_declarations_for_every_declared_member

/// Covers: SW-02@v2, BS20@v2, BRANCH-STAGE-PLAN-FROM-SPEC-AND-SINGLE-SOURCE
/// Contract: DiscoveryStagePlanParams::from_spec merges primary and additional configured sources with typed candidate limits, and from_single_source_of_plan narrows configured_sources to {selected_source} while preserving every remaining plan parameter.
/// Arrange: a DiscoveryStagePlanSpecParams with Local primary source, {Pex, SeederMap} additional sources, LocalNetwork policy, EvmAbi codec, 64 per-source limit, 320 aggregated limit, and Settled tier, plus a SingleSourceDiscoveryStagePlanParams selecting SeederMap.
/// Act: construct multi_plan via from_spec and single_plan via from_single_source_of_plan.
/// Assert: multi_plan holds {Local, Pex, SeederMap} and exact limits/tier, while single_plan holds {SeederMap} and preserves LocalNetwork, EvmAbi, 64, 320, and Settled.
#[test]
fn discovery_stage_plan_from_spec_and_single_source_preserve_bounds_and_narrow_sources() {
    // Arrange
    let per_64 =
        build_discovery_per_source_candidate_limit(DiscoveryPerSourceCandidateLimitOverrides {
            limit: Some(64),
        });
    let agg_320 =
        build_discovery_aggregated_candidate_limit(DiscoveryAggregatedCandidateLimitOverrides {
            limit: Some(320),
        });
    let spec_params =
        build_discovery_stage_plan_spec_params(DiscoveryStagePlanSpecParamsOverrides {
            primary_source: Some(DiscoveryIdentifier::Local),
            additional_sources: Some(BTreeSet::from([
                DiscoveryIdentifier::Pex,
                DiscoveryIdentifier::SeederMap,
            ])),
            admitted_peer_policy: Some(DiscoveryAdmittedPeerPolicy::LocalNetwork),
            output_codec_kind: Some(SwarmCodecKind::EvmAbi),
            max_candidates_per_source: Some(per_64),
            max_aggregated_candidates: Some(agg_320),
            minimum_seeder_map_settlement_tier: Some(SettlementTierIdentifier::Settled),
        });

    // Act
    let multi_plan = DiscoveryStagePlanParams::from_spec(spec_params);
    let single_plan = DiscoveryStagePlanParams::from_single_source_of_plan(
        build_single_source_discovery_stage_plan_params(
            SingleSourceDiscoveryStagePlanParamsOverrides {
                base_plan: Some(multi_plan.clone()),
                selected_source: Some(DiscoveryIdentifier::SeederMap),
            },
        ),
    );

    // Assert
    assert_eq!(
        multi_plan.configured_sources(),
        &BTreeSet::from([
            DiscoveryIdentifier::Local,
            DiscoveryIdentifier::Pex,
            DiscoveryIdentifier::SeederMap,
        ])
    );
    assert_eq!(
        multi_plan.admitted_peer_policy(),
        DiscoveryAdmittedPeerPolicy::LocalNetwork
    );
    assert_eq!(multi_plan.output_codec_kind(), SwarmCodecKind::EvmAbi);
    assert_eq!(multi_plan.max_candidates_per_source(), 64);
    assert_eq!(multi_plan.max_aggregated_candidates(), 320);
    assert_eq!(
        multi_plan.minimum_seeder_map_settlement_tier(),
        SettlementTierIdentifier::Settled
    );

    assert_eq!(
        single_plan.configured_sources(),
        &BTreeSet::from([DiscoveryIdentifier::SeederMap])
    );
    assert!(single_plan.includes_source(DiscoveryIdentifier::SeederMap));
    assert!(!single_plan.includes_source(DiscoveryIdentifier::Local));
    assert_eq!(
        single_plan.admitted_peer_policy(),
        DiscoveryAdmittedPeerPolicy::LocalNetwork
    );
    assert_eq!(single_plan.output_codec_kind(), SwarmCodecKind::EvmAbi);
    assert_eq!(single_plan.max_candidates_per_source(), 64);
    assert_eq!(single_plan.max_aggregated_candidates(), 320);
    assert_eq!(
        single_plan.minimum_seeder_map_settlement_tier(),
        SettlementTierIdentifier::Settled
    );
} // discovery_stage_plan_from_spec_and_single_source_preserve_bounds_and_narrow_sources
