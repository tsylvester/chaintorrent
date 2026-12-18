//! Unit tests proving `SeederMapInnerChainReadExpectation`, `DiscoveryDeclaration`, and `DiscoveryStagePlanParams` invariants for [`super`].

use std::collections::BTreeSet;

use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, SettlementTierIdentifier,
};
use protocol_products::merkle_commitment::CommitmentSchemeId;
use protocol_products::swarm_locators::{
    CandidatePeerEndpointKind, CandidatePeerPolicy, SwarmCodecKind, SwarmLocatorForm,
    SwarmLocatorKind,
};

use super::{
    ComputeMemberOutputFormParamsOverrides, DiscoveryAdmittedPeerPolicy,
    DiscoveryCandidatePeerSetForm, DiscoveryCrashRepetition, DiscoveryDeclaration,
    DiscoveryDeclarationConstructorParamsOverrides, DiscoveryDeclarationError,
    DiscoveryDeclarationOverrides, DiscoveryEffectPosture, DiscoveryIdentifier,
    DiscoveryInnerServiceExpectation, DiscoveryLocatorQueryForm, DiscoveryMemberOutputForm,
    DiscoveryStagePlanParams, DiscoveryStagePlanParamsConstructorParamsOverrides,
    DiscoveryStagePlanParamsOverrides, MAX_AGGREGATED_CANDIDATE_PEERS,
    MAX_CANDIDATES_PER_SOURCE_LIMIT, MIN_CANDIDATES_PER_SOURCE_LIMIT,
    SeederMapInnerChainReadExpectation,
    SeederMapInnerChainReadExpectationConstructorParamsOverrides,
    SeederMapInnerChainReadExpectationOverrides, build_compute_member_output_form_params,
    build_discovery_declaration, build_discovery_declaration_constructor_params,
    build_discovery_stage_plan_params, build_discovery_stage_plan_params_constructor_params,
    build_seeder_map_inner_chain_read_expectation,
    build_seeder_map_inner_chain_read_expectation_constructor_params,
};

/// Covers: BS16@v2, BS20@v2, BRANCH-SEEDER-MAP-CHAIN-READ-EMPTY-LOCATORS, BRANCH-SEEDER-MAP-CHAIN-READ-ROOT-ONLY-LOCATOR, BRANCH-SEEDER-MAP-CHAIN-READ-INVALID-ENDPOINT-KINDS, BRANCH-SEEDER-MAP-CHAIN-READ-VALID
/// Contract: SeederMapInnerChainReadExpectation::try_new refuses empty locator sets, RootOnly locators (in ascending BTreeSet order), empty endpoint sets, and sets omitting OverlayRelay, while admitting deployment-scoped locators with OverlayRelay.
/// Arrange: four invalid parameter overrides (empty locators, mixed RootOnly + DeploymentCiphertext locators, empty endpoint kinds, Ipv4/Ipv6-only endpoint kinds) and one valid deployment-scoped OverlayRelay expectation.
/// Act: invoke SeederMapInnerChainReadExpectation::try_new on all five parameter sets.
/// Assert: each invalid input fails with its exact DiscoveryDeclarationError variant and the valid expectation preserves deployment_id_form, minimum_settlement_tier, expected_chain_locator_forms, and supported_endpoint_kinds.
#[test]
fn seeder_map_inner_chain_read_expectation_enforces_deployment_scoped_locators_and_overlay_relay() {
    // Arrange
    let first_root_only = SwarmLocatorForm::BitTorrentV1RootOnly {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let later_root_only = SwarmLocatorForm::MerkleStreamRootOnly {
        scheme_id: CommitmentSchemeId::Blake3Bao1k,
        codec_kind: SwarmCodecKind::EvmAbi,
    };
    let valid_cipher_form = SwarmLocatorForm::MerkleStreamDeploymentCiphertext {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let valid_sidecar_form = SwarmLocatorForm::BitTorrentV1DeploymentSidecar {
        scheme_id: CommitmentSchemeId::Blake3Bao1k,
        codec_kind: SwarmCodecKind::EvmAbi,
    };
    let empty_locators_params = build_seeder_map_inner_chain_read_expectation_constructor_params(
        SeederMapInnerChainReadExpectationConstructorParamsOverrides {
            expected_chain_locator_forms: Some(BTreeSet::new()),
            ..Default::default()
        },
    );
    let root_only_params = build_seeder_map_inner_chain_read_expectation_constructor_params(
        SeederMapInnerChainReadExpectationConstructorParamsOverrides {
            expected_chain_locator_forms: Some(BTreeSet::from([
                later_root_only,
                valid_cipher_form,
                first_root_only,
            ])),
            ..Default::default()
        },
    );
    let empty_endpoints_params = build_seeder_map_inner_chain_read_expectation_constructor_params(
        SeederMapInnerChainReadExpectationConstructorParamsOverrides {
            supported_endpoint_kinds: Some(BTreeSet::new()),
            ..Default::default()
        },
    );
    let no_overlay_params = build_seeder_map_inner_chain_read_expectation_constructor_params(
        SeederMapInnerChainReadExpectationConstructorParamsOverrides {
            supported_endpoint_kinds: Some(BTreeSet::from([
                CandidatePeerEndpointKind::Ipv4,
                CandidatePeerEndpointKind::Ipv6,
            ])),
            ..Default::default()
        },
    );
    let valid_locators = BTreeSet::from([valid_cipher_form, valid_sidecar_form]);
    let valid_endpoints = BTreeSet::from([
        CandidatePeerEndpointKind::Ipv6,
        CandidatePeerEndpointKind::OverlayRelay,
    ]);
    let valid_params = build_seeder_map_inner_chain_read_expectation_constructor_params(
        SeederMapInnerChainReadExpectationConstructorParamsOverrides {
            minimum_settlement_tier: Some(SettlementTierIdentifier::Hard),
            expected_chain_locator_forms: Some(valid_locators.clone()),
            supported_endpoint_kinds: Some(valid_endpoints.clone()),
            ..Default::default()
        },
    );

    // Act
    let empty_locators_res = SeederMapInnerChainReadExpectation::try_new(empty_locators_params);
    let root_only_res = SeederMapInnerChainReadExpectation::try_new(root_only_params);
    let empty_endpoints_res = SeederMapInnerChainReadExpectation::try_new(empty_endpoints_params);
    let no_overlay_res = SeederMapInnerChainReadExpectation::try_new(no_overlay_params);
    let valid_res = SeederMapInnerChainReadExpectation::try_new(valid_params);

    // Assert
    assert_eq!(
        empty_locators_res,
        Err(DiscoveryDeclarationError::EmptyExpectedChainLocatorForms)
    );
    assert_eq!(
        root_only_res,
        Err(
            DiscoveryDeclarationError::RootOnlyLocatorInChainDeploymentExpectation {
                offending_form: first_root_only,
            }
        )
    );
    assert_eq!(
        empty_endpoints_res,
        Err(DiscoveryDeclarationError::EmptySupportedEndpointKinds)
    );
    assert_eq!(
        no_overlay_res,
        Err(DiscoveryDeclarationError::MissingOverlayRelaySupportOnSeederMap)
    );
    let expected = build_seeder_map_inner_chain_read_expectation(
        SeederMapInnerChainReadExpectationOverrides {
            minimum_settlement_tier: Some(SettlementTierIdentifier::Hard),
            expected_chain_locator_forms: Some(valid_locators.clone()),
            supported_endpoint_kinds: Some(valid_endpoints.clone()),
            ..Default::default()
        },
    );
    assert_eq!(valid_res, Ok(expected.clone()));
    assert_eq!(
        expected.deployment_id_form(),
        DeploymentIdFormDescriptor::CanonicalBytes64
    );
    assert_eq!(
        expected.minimum_settlement_tier(),
        SettlementTierIdentifier::Hard
    );
    assert_eq!(expected.expected_chain_locator_forms(), &valid_locators);
    assert_eq!(expected.supported_endpoint_kinds(), &valid_endpoints);
} // seeder_map_inner_chain_read_expectation_enforces_deployment_scoped_locators_and_overlay_relay

/// Covers: SW-02@v2, BS16@v2, BS20@v2, BRANCH-DECLARATION-EMPTY-ACCEPTED-QUERY-FORMS, BRANCH-DECLARATION-INVALID-OUTPUT-CODECS-OR-LIMIT, BRANCH-DECLARATION-INNER-SERVICE-OR-FAILURE-POSTURE-MISMATCH, BRANCH-DECLARATION-TRY-NEW-VALID
/// Contract: DiscoveryDeclaration::try_new refuses empty query forms, empty output codecs, out-of-bounds candidate ceilings, inner-service mismatches across SeederMap and non-SeederMap members, and disabled post-admission failure flags, while admitting valid declarations.
/// Arrange: invalid parameter sets for each refusal condition and valid declarations for Tracker (None inner expectation) and SeederMap (SeederMapChainLocators expectation).
/// Act: invoke DiscoveryDeclaration::try_new on every parameter set and inspect accessors on admitted declarations.
/// Assert: each invalid input returns its exact DiscoveryDeclarationError variant and both valid declarations preserve every private field via their accessors.
#[test]
fn discovery_declaration_try_new_validates_forms_codecs_limits_inner_service_and_failure_posture() {
    // Arrange
    let inner_expectation = build_seeder_map_inner_chain_read_expectation(
        SeederMapInnerChainReadExpectationOverrides::default(),
    );
    let empty_forms = build_discovery_declaration_constructor_params(
        DiscoveryDeclarationConstructorParamsOverrides {
            accepted_query_forms: Some(BTreeSet::new()),
            ..Default::default()
        },
    );
    let empty_codecs = build_discovery_declaration_constructor_params(
        DiscoveryDeclarationConstructorParamsOverrides {
            supported_output_codecs: Some(BTreeSet::new()),
            ..Default::default()
        },
    );
    let zero_limit = build_discovery_declaration_constructor_params(
        DiscoveryDeclarationConstructorParamsOverrides {
            max_candidates_per_query: Some(0),
            ..Default::default()
        },
    );
    let high_limit = build_discovery_declaration_constructor_params(
        DiscoveryDeclarationConstructorParamsOverrides {
            max_candidates_per_query: Some(257),
            ..Default::default()
        },
    );
    let unexpected_inner = build_discovery_declaration_constructor_params(
        DiscoveryDeclarationConstructorParamsOverrides {
            identifier: Some(DiscoveryIdentifier::Tracker),
            inner_service_expectation: Some(
                DiscoveryInnerServiceExpectation::SeederMapChainLocators(inner_expectation.clone()),
            ),
            ..Default::default()
        },
    );
    let missing_seeder_inner = build_discovery_declaration_constructor_params(
        DiscoveryDeclarationConstructorParamsOverrides {
            identifier: Some(DiscoveryIdentifier::SeederMap),
            inner_service_expectation: Some(DiscoveryInnerServiceExpectation::None),
            ..Default::default()
        },
    );
    let disabled_failure_flag = build_discovery_declaration_constructor_params(
        DiscoveryDeclarationConstructorParamsOverrides {
            identifier: Some(DiscoveryIdentifier::Pex),
            can_raise_post_admission_failure: Some(false),
            ..Default::default()
        },
    );

    // Act
    let tracker_decl = build_discovery_declaration(DiscoveryDeclarationOverrides {
        identifier: Some(DiscoveryIdentifier::Tracker),
        emission_policy: Some(CandidatePeerPolicy::ObservedUnfiltered),
        max_candidates_per_query: Some(MIN_CANDIDATES_PER_SOURCE_LIMIT),
        ..Default::default()
    });
    let seeder_decl = build_discovery_declaration(DiscoveryDeclarationOverrides {
        identifier: Some(DiscoveryIdentifier::SeederMap),
        max_candidates_per_query: Some(MAX_CANDIDATES_PER_SOURCE_LIMIT),
        ..Default::default()
    });

    // Assert
    assert_eq!(
        DiscoveryDeclaration::try_new(empty_forms),
        Err(DiscoveryDeclarationError::EmptyAcceptedQueryForms)
    );
    assert_eq!(
        DiscoveryDeclaration::try_new(empty_codecs),
        Err(DiscoveryDeclarationError::EmptySupportedOutputCodecs)
    );
    assert_eq!(
        DiscoveryDeclaration::try_new(zero_limit),
        Err(DiscoveryDeclarationError::CandidateLimitOutOfBounds {
            actual_limit: 0,
            min_limit: MIN_CANDIDATES_PER_SOURCE_LIMIT,
            max_limit: MAX_CANDIDATES_PER_SOURCE_LIMIT,
        })
    );
    assert_eq!(
        DiscoveryDeclaration::try_new(high_limit),
        Err(DiscoveryDeclarationError::CandidateLimitOutOfBounds {
            actual_limit: 257,
            min_limit: MIN_CANDIDATES_PER_SOURCE_LIMIT,
            max_limit: MAX_CANDIDATES_PER_SOURCE_LIMIT,
        })
    );
    assert_eq!(
        DiscoveryDeclaration::try_new(unexpected_inner),
        Err(
            DiscoveryDeclarationError::UnexpectedInnerServiceOnNonSeederMap {
                member: DiscoveryIdentifier::Tracker,
            }
        )
    );
    assert_eq!(
        DiscoveryDeclaration::try_new(missing_seeder_inner),
        Err(DiscoveryDeclarationError::MissingSeederMapInnerChainExpectation)
    );
    assert_eq!(
        DiscoveryDeclaration::try_new(disabled_failure_flag),
        Err(
            DiscoveryDeclarationError::PostAdmissionFailureFlagDisabled {
                member: DiscoveryIdentifier::Pex,
            }
        )
    );
    assert_eq!(tracker_decl.identifier(), DiscoveryIdentifier::Tracker);
    assert_eq!(
        tracker_decl.emission_policy(),
        CandidatePeerPolicy::ObservedUnfiltered
    );
    assert_eq!(tracker_decl.max_candidates_per_query(), 1);
    assert_eq!(
        tracker_decl.inner_service_expectation(),
        &DiscoveryInnerServiceExpectation::None
    );
    assert_eq!(
        tracker_decl.effect_posture(),
        DiscoveryEffectPosture::ReadOnlyNonIrreversible
    );
    assert_eq!(
        tracker_decl.crash_repetition(),
        DiscoveryCrashRepetition::SafeIdempotentRetry
    );
    assert!(tracker_decl.can_raise_post_admission_failure());
    assert_eq!(
        seeder_decl.inner_service_expectation(),
        &DiscoveryInnerServiceExpectation::SeederMapChainLocators(inner_expectation)
    );
    assert_eq!(seeder_decl.accepted_query_forms().len(), 1);
    assert_eq!(seeder_decl.supported_output_codecs().len(), 2);
} // discovery_declaration_try_new_validates_forms_codecs_limits_inner_service_and_failure_posture

/// Covers: SW-02@v2, BS20@v2, BRANCH-DECLARATION-COMPUTE-MEMBER-OUTPUT-UNSUPPORTED, BRANCH-DECLARATION-COMPUTE-MEMBER-OUTPUT-ACCEPTED
/// Contract: DiscoveryDeclaration::compute_member_output_form returns None for unaccepted query forms or unsupported output codecs and Some(DiscoveryMemberOutputForm) inheriting query_form.scheme_id() when both match.
/// Arrange: a Local declaration accepting only Blake3Bao1k RootOnly queries and FieldFrame output, paired with accepted, wrong-query-form, and wrong-codec parameter sets.
/// Act: evaluate accepts_query_form, supports_output_codec, and compute_member_output_form across all three combinations.
/// Assert: unsupported query form and unsupported codec both yield None, while the accepted pair yields Some(DiscoveryMemberOutputForm::LocalNetwork { source: Local, scheme_id: Blake3Bao1k, codec_kind: FieldFrame }).
#[test]
fn discovery_declaration_computes_member_output_form_only_for_accepted_query_and_codec() {
    // Arrange
    let accepted_query = DiscoveryLocatorQueryForm::RootOnly {
        locator_kind: SwarmLocatorKind::MerkleStreamNative,
        scheme_id: CommitmentSchemeId::Blake3Bao1k,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let rejected_query = DiscoveryLocatorQueryForm::RootOnly {
        locator_kind: SwarmLocatorKind::BitTorrentV1,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let declaration = build_discovery_declaration(DiscoveryDeclarationOverrides {
        identifier: Some(DiscoveryIdentifier::Local),
        accepted_query_forms: Some(BTreeSet::from([accepted_query])),
        emission_policy: Some(CandidatePeerPolicy::LocalNetworkAdmitted),
        supported_output_codecs: Some(BTreeSet::from([SwarmCodecKind::FieldFrame])),
        ..Default::default()
    });
    let valid_compute_params =
        build_compute_member_output_form_params(ComputeMemberOutputFormParamsOverrides {
            query_form: Some(accepted_query),
            output_codec_kind: Some(SwarmCodecKind::FieldFrame),
        });
    let bad_query_params =
        build_compute_member_output_form_params(ComputeMemberOutputFormParamsOverrides {
            query_form: Some(rejected_query),
            output_codec_kind: Some(SwarmCodecKind::FieldFrame),
        });
    let bad_codec_params =
        build_compute_member_output_form_params(ComputeMemberOutputFormParamsOverrides {
            query_form: Some(accepted_query),
            output_codec_kind: Some(SwarmCodecKind::EvmAbi),
        });

    // Act
    let valid_output = declaration.compute_member_output_form(valid_compute_params);
    let bad_query_output = declaration.compute_member_output_form(bad_query_params);
    let bad_codec_output = declaration.compute_member_output_form(bad_codec_params);

    // Assert
    assert!(declaration.accepts_query_form(accepted_query));
    assert!(!declaration.accepts_query_form(rejected_query));
    assert!(declaration.supports_output_codec(SwarmCodecKind::FieldFrame));
    assert!(!declaration.supports_output_codec(SwarmCodecKind::EvmAbi));
    assert_eq!(bad_query_output, None);
    assert_eq!(bad_codec_output, None);
    assert_eq!(
        valid_output,
        Some(DiscoveryMemberOutputForm::LocalNetwork {
            source: DiscoveryIdentifier::Local,
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
            codec_kind: SwarmCodecKind::FieldFrame,
        })
    );
} // discovery_declaration_computes_member_output_form_only_for_accepted_query_and_codec

/// Covers: SW-02@v2, BS20@v2, BRANCH-STAGE-PLAN-EMPTY-CONFIGURED-SOURCES, BRANCH-STAGE-PLAN-CANDIDATE-LIMITS-OUT-OF-BOUNDS, BRANCH-STAGE-PLAN-VALID-AND-OUTPUT-FORM
/// Contract: DiscoveryStagePlanParams::try_new refuses empty configured sources and out-of-bounds per-source or aggregated candidate ceilings, while admitting valid multi-source plans and computing inherited stage output forms.
/// Arrange: empty-source, zero/257 per-source limit, and zero/1281 aggregated limit overrides alongside a valid LocalNetwork stage plan.
/// Act: invoke DiscoveryStagePlanParams::try_new on each parameter set and evaluate includes_source, accessors, and compute_stage_output_form on the valid plan.
/// Assert: each invalid input returns its exact DiscoveryDeclarationError variant, and the valid plan exposes configured sources, scalars, membership queries, and inherited DiscoveryCandidatePeerSetForm::LocalNetwork.
#[test]
fn discovery_stage_plan_params_enforces_source_and_candidate_bounds_and_computes_stage_output_form()
{
    // Arrange
    let empty_sources = build_discovery_stage_plan_params_constructor_params(
        DiscoveryStagePlanParamsConstructorParamsOverrides {
            configured_sources: Some(BTreeSet::new()),
            ..Default::default()
        },
    );
    let source_limit_zero = build_discovery_stage_plan_params_constructor_params(
        DiscoveryStagePlanParamsConstructorParamsOverrides {
            max_candidates_per_source: Some(0),
            ..Default::default()
        },
    );
    let source_limit_high = build_discovery_stage_plan_params_constructor_params(
        DiscoveryStagePlanParamsConstructorParamsOverrides {
            max_candidates_per_source: Some(257),
            ..Default::default()
        },
    );
    let agg_limit_zero = build_discovery_stage_plan_params_constructor_params(
        DiscoveryStagePlanParamsConstructorParamsOverrides {
            max_aggregated_candidates: Some(0),
            ..Default::default()
        },
    );
    let agg_limit_high = build_discovery_stage_plan_params_constructor_params(
        DiscoveryStagePlanParamsConstructorParamsOverrides {
            max_aggregated_candidates: Some(1_281),
            ..Default::default()
        },
    );
    let query_form = DiscoveryLocatorQueryForm::DeploymentCiphertext {
        locator_kind: SwarmLocatorKind::BitTorrentV1,
        scheme_id: CommitmentSchemeId::Blake3Bao1k,
        codec_kind: SwarmCodecKind::FieldFrame,
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
    };

    // Act
    let stage_plan = build_discovery_stage_plan_params(DiscoveryStagePlanParamsOverrides {
        configured_sources: Some(BTreeSet::from([
            DiscoveryIdentifier::Local,
            DiscoveryIdentifier::Pex,
        ])),
        admitted_peer_policy: Some(DiscoveryAdmittedPeerPolicy::LocalNetwork),
        output_codec_kind: Some(SwarmCodecKind::EvmAbi),
        max_candidates_per_source: Some(16),
        max_aggregated_candidates: Some(64),
        minimum_seeder_map_settlement_tier: Some(SettlementTierIdentifier::Settled),
    });
    let output_form = stage_plan.compute_stage_output_form(query_form);

    // Assert
    assert_eq!(
        DiscoveryStagePlanParams::try_new(empty_sources),
        Err(DiscoveryDeclarationError::EmptyConfiguredSources)
    );
    assert_eq!(
        DiscoveryStagePlanParams::try_new(source_limit_zero),
        Err(DiscoveryDeclarationError::CandidateLimitOutOfBounds {
            actual_limit: 0,
            min_limit: MIN_CANDIDATES_PER_SOURCE_LIMIT,
            max_limit: MAX_CANDIDATES_PER_SOURCE_LIMIT,
        })
    );
    assert_eq!(
        DiscoveryStagePlanParams::try_new(source_limit_high),
        Err(DiscoveryDeclarationError::CandidateLimitOutOfBounds {
            actual_limit: 257,
            min_limit: MIN_CANDIDATES_PER_SOURCE_LIMIT,
            max_limit: MAX_CANDIDATES_PER_SOURCE_LIMIT,
        })
    );
    assert_eq!(
        DiscoveryStagePlanParams::try_new(agg_limit_zero),
        Err(
            DiscoveryDeclarationError::AggregatedCandidateLimitOutOfBounds {
                actual_limit: 0,
                min_limit: 1,
                max_limit: MAX_AGGREGATED_CANDIDATE_PEERS,
            }
        )
    );
    assert_eq!(
        DiscoveryStagePlanParams::try_new(agg_limit_high),
        Err(
            DiscoveryDeclarationError::AggregatedCandidateLimitOutOfBounds {
                actual_limit: 1_281,
                min_limit: 1,
                max_limit: MAX_AGGREGATED_CANDIDATE_PEERS,
            }
        )
    );
    assert_eq!(
        stage_plan.configured_sources(),
        &BTreeSet::from([DiscoveryIdentifier::Local, DiscoveryIdentifier::Pex])
    );
    assert!(stage_plan.includes_source(DiscoveryIdentifier::Local));
    assert!(!stage_plan.includes_source(DiscoveryIdentifier::Dht));
    assert_eq!(
        stage_plan.admitted_peer_policy(),
        DiscoveryAdmittedPeerPolicy::LocalNetwork
    );
    assert_eq!(stage_plan.output_codec_kind(), SwarmCodecKind::EvmAbi);
    assert_eq!(stage_plan.max_candidates_per_source(), 16);
    assert_eq!(stage_plan.max_aggregated_candidates(), 64);
    assert_eq!(
        stage_plan.minimum_seeder_map_settlement_tier(),
        SettlementTierIdentifier::Settled
    );
    assert_eq!(
        output_form,
        DiscoveryCandidatePeerSetForm::LocalNetwork {
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
            codec_kind: SwarmCodecKind::EvmAbi,
        }
    );
} // discovery_stage_plan_params_enforces_source_and_candidate_bounds_and_computes_stage_output_form
