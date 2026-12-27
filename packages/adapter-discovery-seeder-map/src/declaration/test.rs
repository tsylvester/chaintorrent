//! Unit tests covering static Layer-2 `seeder_map` member-declaration constants, inner
//! `chain-port` alignment constants, `build_seeder_map_discovery_declaration`, and `test-support`
//! builders and mock for [`super`].

use std::collections::BTreeSet;

use chain_port::declaration::{ChainCrashRepetitionPolicy, ChainEffectPosture, ChainOperation};
use chain_port::ledger_views::ChainIdentifier;
use discovery_port::declaration::{
    ComputeMemberOutputFormParams, DeploymentScopedLocatorForm, DiscoveryCrashRepetition,
    DiscoveryEffectPosture, DiscoveryIdentifier, DiscoveryInnerServiceExpectation,
    DiscoveryInputSlot, DiscoveryLocatorQueryForm, DiscoveryMemberOutputForm,
    DiscoveryPerSourceCandidateLimit, DiscoveryPerSourceCandidateLimitOverrides,
    build_discovery_per_source_candidate_limit,
};
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, SettlementTierIdentifier,
};
use protocol_products::merkle_commitment::CommitmentSchemeId;
use protocol_products::swarm_locators::{
    CandidatePeerEndpointKind, CandidatePeerPolicy, DiscoverySourceId, SwarmCodecKind,
    SwarmLocatorForm, SwarmLocatorKind, SwarmLocatorScope,
};

use crate::settings::{
    SeederMapDiscoverySettings, SeederMapDiscoverySettingsOverrides,
    build_seeder_map_discovery_settings,
};

use super::{
    SEEDER_MAP_ACCEPTED_QUERY_FORMS, SEEDER_MAP_CRASH_REPETITION, SEEDER_MAP_DEPLOYMENT_ID_FORM,
    SEEDER_MAP_DISCOVERY_IDENTIFIER, SEEDER_MAP_EFFECT_POSTURE, SEEDER_MAP_EMISSION_POLICY,
    SEEDER_MAP_EXPECTED_CHAIN_LOCATOR_FORMS, SEEDER_MAP_INNER_CHAIN_CRASH_REPETITION,
    SEEDER_MAP_INNER_CHAIN_EFFECT_POSTURE, SEEDER_MAP_INNER_CHAIN_OPERATION,
    SEEDER_MAP_PRIMARY_ACCEPTED_QUERY_FORM, SEEDER_MAP_PRIMARY_CHAIN_LOCATOR_FORM,
    SEEDER_MAP_PRIMARY_OUTPUT_CODEC, SEEDER_MAP_SUPPORTED_CHAIN_IDENTIFIERS,
    SEEDER_MAP_SUPPORTED_ENDPOINT_KINDS, SEEDER_MAP_SUPPORTED_OUTPUT_CODECS,
    SeederMapDiscoveryDeclarationFn, SeederMapDiscoveryDeclarationPayloadOverrides,
    build_default_seeder_map_discovery_declaration, build_seeder_map_discovery_declaration,
    build_seeder_map_discovery_declaration_deps, build_seeder_map_discovery_declaration_params,
    build_seeder_map_discovery_declaration_payload, mock_build_seeder_map_discovery_declaration,
};

/// Covers: SW-02@v2, BS16@v2, BS20@v2, BX09, BX12, BRANCH-SEEDER-MAP-DECLARATION-CONSTRUCT
/// Contract: static seeder_map member-declaration and inner chain-port alignment constants bind exact member identity, CanonicalBytes64 deployment IDs, read-only chain alignment, OverlayRelay-only endpoints, dual output codecs, and strictly ascending 16-element deployment-scoped locator and query form arrays excluding all 8 RootOnly variants.
/// Arrange: all static SEEDER_MAP_* constants and upstream DiscoveryLocatorQueryForm::ALL.
/// Act: inspect scalar constants, collect accepted and chain locator forms into BTreeSets, and partition DiscoveryLocatorQueryForm::ALL into deployment-scoped vs RootOnly forms.
/// Assert: every constant matches its exact specification value, both 16-element arrays are strictly ascending under Ord, supported endpoints equal [OverlayRelay], and accepted query forms equal all 16 deployment-scoped forms with zero RootOnly forms.
#[test]
fn static_seeder_map_constants_align_with_discovery_and_chain_ports() {
    // Arrange
    let root_only_forms: Vec<DiscoveryLocatorQueryForm> = DiscoveryLocatorQueryForm::ALL
        .into_iter()
        .filter(|form| !form.is_deployment_scoped())
        .collect();
    let deployment_scoped_forms: Vec<DiscoveryLocatorQueryForm> = DiscoveryLocatorQueryForm::ALL
        .into_iter()
        .filter(|form| form.is_deployment_scoped())
        .collect();

    // Act
    let expected_chain_set: BTreeSet<DeploymentScopedLocatorForm> =
        SEEDER_MAP_EXPECTED_CHAIN_LOCATOR_FORMS
            .into_iter()
            .collect();
    let accepted_query_set: BTreeSet<DiscoveryLocatorQueryForm> =
        SEEDER_MAP_ACCEPTED_QUERY_FORMS.into_iter().collect();
    let chain_forms_strictly_ascending = SEEDER_MAP_EXPECTED_CHAIN_LOCATOR_FORMS
        .windows(2)
        .all(|pair| pair[0] < pair[1]);
    let query_forms_strictly_ascending = SEEDER_MAP_ACCEPTED_QUERY_FORMS
        .windows(2)
        .all(|pair| pair[0] < pair[1]);

    // Assert
    assert_eq!(
        SEEDER_MAP_DISCOVERY_IDENTIFIER,
        DiscoveryIdentifier::SeederMap
    );
    assert_eq!(
        SEEDER_MAP_DISCOVERY_IDENTIFIER.source_id(),
        DiscoverySourceId::SeederMap
    );
    assert_eq!(
        SEEDER_MAP_DEPLOYMENT_ID_FORM,
        DeploymentIdFormDescriptor::CanonicalBytes64
    );
    assert_eq!(
        SEEDER_MAP_INNER_CHAIN_OPERATION,
        ChainOperation::ReadDeploymentAndLocators
    );
    assert_eq!(
        SEEDER_MAP_INNER_CHAIN_EFFECT_POSTURE,
        ChainEffectPosture::ReadOnlyExternalView
    );
    assert_eq!(
        SEEDER_MAP_INNER_CHAIN_CRASH_REPETITION,
        ChainCrashRepetitionPolicy::IdempotentReadOnlyQuery
    );
    assert_eq!(
        SEEDER_MAP_SUPPORTED_CHAIN_IDENTIFIERS,
        [ChainIdentifier::Base, ChainIdentifier::ChainPq]
    );
    assert_eq!(
        SEEDER_MAP_EMISSION_POLICY,
        CandidatePeerPolicy::ObservedUnfiltered
    );
    assert_eq!(
        SEEDER_MAP_EFFECT_POSTURE,
        DiscoveryEffectPosture::ReadOnlyNonIrreversible
    );
    assert_eq!(
        SEEDER_MAP_CRASH_REPETITION,
        DiscoveryCrashRepetition::SafeIdempotentRetry
    );
    assert_eq!(
        SEEDER_MAP_PRIMARY_CHAIN_LOCATOR_FORM,
        DeploymentScopedLocatorForm::DeploymentCiphertext {
            locator_kind: SwarmLocatorKind::BitTorrentV1,
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: SwarmCodecKind::FieldFrame,
            deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        }
    );
    assert_eq!(
        SEEDER_MAP_PRIMARY_ACCEPTED_QUERY_FORM,
        SEEDER_MAP_PRIMARY_CHAIN_LOCATOR_FORM.to_discovery_query_form()
    );
    assert_eq!(SEEDER_MAP_EXPECTED_CHAIN_LOCATOR_FORMS.len(), 16);
    assert_eq!(expected_chain_set.len(), 16);
    assert!(chain_forms_strictly_ascending);
    assert_eq!(SEEDER_MAP_ACCEPTED_QUERY_FORMS.len(), 16);
    assert_eq!(accepted_query_set.len(), 16);
    assert!(query_forms_strictly_ascending);
    assert_eq!(root_only_forms.len(), 8);
    assert_eq!(
        SEEDER_MAP_ACCEPTED_QUERY_FORMS.as_slice(),
        deployment_scoped_forms.as_slice()
    );
    for root_form in root_only_forms {
        assert!(!accepted_query_set.contains(&root_form));
    }
    assert_eq!(
        SEEDER_MAP_SUPPORTED_ENDPOINT_KINDS,
        [CandidatePeerEndpointKind::OverlayRelay]
    );
    assert_eq!(SEEDER_MAP_PRIMARY_OUTPUT_CODEC, SwarmCodecKind::FieldFrame);
    assert_eq!(
        SEEDER_MAP_SUPPORTED_OUTPUT_CODECS,
        [SwarmCodecKind::FieldFrame, SwarmCodecKind::EvmAbi]
    );
} // static_seeder_map_constants_align_with_discovery_and_chain_ports

/// Covers: SW-02@v2, BS16@v2, BS20@v2, BX09, BX12, BRANCH-SEEDER-MAP-DECLARATION-CONSTRUCT
/// Contract: build_seeder_map_discovery_declaration derives a validated DiscoveryDeclaration for DiscoveryIdentifier::SeederMap carrying SeederMapChainLocators with CanonicalBytes64 deployment IDs, 16 deployment-scoped chain locator forms, OverlayRelay-only endpoints, 16 deployment-scoped accepted query forms, dual output codecs, and exact settings-derived minimum_settlement_tier and max_candidates_per_query.
/// Arrange: fieldless deps/params, default SeederMapDiscoverySettings, and SeederMapDiscoveryDeclarationFn function pointer binding.
/// Act: invoke build_seeder_map_discovery_declaration via the SeederMapDiscoveryDeclarationFn signature.
/// Assert: every DiscoveryDeclaration field and SeederMapInnerChainReadExpectation field matches the specification verbatim.
#[test]
fn build_seeder_map_discovery_declaration_binds_default_settings_and_invariants() {
    // Arrange
    let deps = build_seeder_map_discovery_declaration_deps(Default::default());
    let params = build_seeder_map_discovery_declaration_params(Default::default());
    let default_settings = SeederMapDiscoverySettings::defaults();
    let payload = build_seeder_map_discovery_declaration_payload(
        SeederMapDiscoveryDeclarationPayloadOverrides {
            settings: Some(default_settings),
        },
    );
    let builder_fn: SeederMapDiscoveryDeclarationFn = build_seeder_map_discovery_declaration;
    let expected_swarm_forms: BTreeSet<SwarmLocatorForm> = SEEDER_MAP_EXPECTED_CHAIN_LOCATOR_FORMS
        .into_iter()
        .map(DeploymentScopedLocatorForm::to_swarm_locator_form)
        .collect();
    let expected_query_forms: BTreeSet<DiscoveryLocatorQueryForm> =
        SEEDER_MAP_ACCEPTED_QUERY_FORMS.into_iter().collect();

    // Act
    let declaration = builder_fn(&deps, params, payload);

    // Assert
    assert_eq!(declaration.identifier(), DiscoveryIdentifier::SeederMap);
    assert_eq!(
        declaration.effect_posture(),
        DiscoveryEffectPosture::ReadOnlyNonIrreversible
    );
    assert_eq!(
        declaration.crash_repetition(),
        DiscoveryCrashRepetition::SafeIdempotentRetry
    );
    assert!(declaration.can_raise_post_admission_failure());
    assert_eq!(
        declaration.emission_policy(),
        CandidatePeerPolicy::ObservedUnfiltered
    );
    assert_eq!(
        declaration.supported_output_codecs(),
        &BTreeSet::from(SwarmCodecKind::ALL)
    );
    assert_eq!(
        declaration.max_candidates_per_query(),
        default_settings.max_candidates_per_query().get()
    );
    assert_eq!(declaration.accepted_query_forms(), &expected_query_forms);
    let DiscoveryInnerServiceExpectation::SeederMapChainLocators(expectation) =
        declaration.inner_service_expectation()
    else {
        panic!("seeder_map declaration must carry SeederMapChainLocators inner expectation");
    };
    assert_eq!(
        expectation.deployment_id_form(),
        DeploymentIdFormDescriptor::CanonicalBytes64
    );
    assert_eq!(
        expectation.minimum_settlement_tier(),
        default_settings.minimum_settlement_tier()
    );
    assert_eq!(
        expectation.expected_chain_locator_forms(),
        &expected_swarm_forms
    );
    assert!(
        expectation
            .expected_chain_locator_forms()
            .iter()
            .all(|form| form.scope() != SwarmLocatorScope::RootOnly)
    );
    assert_eq!(
        expectation.supported_endpoint_kinds(),
        &BTreeSet::from([CandidatePeerEndpointKind::OverlayRelay])
    );
} // build_seeder_map_discovery_declaration_binds_default_settings_and_invariants

/// Covers: SW-02@v2, BS16@v2, BS20@v2, BRANCH-SEEDER-MAP-DECLARATION-CONSTRUCT
/// Contract: build_seeder_map_discovery_declaration propagates every SettlementTierIdentifier and boundary DiscoveryPerSourceCandidateLimit from admitted SeederMapDiscoverySettings verbatim into the declaration.
/// Arrange: fieldless deps/params and admitted settings across all four SettlementTierIdentifier variants paired with MIN (1), interior (32), interior (128), and MAX (256) candidate limits.
/// Act: invoke build_seeder_map_discovery_declaration for each settings combination.
/// Assert: each returned DiscoveryDeclaration reports the exact minimum_settlement_tier and max_candidates_per_query from payload.settings.
#[test]
fn build_seeder_map_discovery_declaration_propagates_all_tiers_and_candidate_bounds() {
    // Arrange
    let deps = build_seeder_map_discovery_declaration_deps(Default::default());
    let params = build_seeder_map_discovery_declaration_params(Default::default());
    let cases = [
        (
            SettlementTierIdentifier::Included,
            DiscoveryPerSourceCandidateLimit::MIN,
        ),
        (
            SettlementTierIdentifier::Soft,
            build_discovery_per_source_candidate_limit(DiscoveryPerSourceCandidateLimitOverrides {
                limit: Some(32),
            }),
        ),
        (
            SettlementTierIdentifier::Hard,
            build_discovery_per_source_candidate_limit(DiscoveryPerSourceCandidateLimitOverrides {
                limit: Some(128),
            }),
        ),
        (
            SettlementTierIdentifier::Settled,
            DiscoveryPerSourceCandidateLimit::MAX,
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(|(tier, limit)| {
            let settings =
                build_seeder_map_discovery_settings(SeederMapDiscoverySettingsOverrides {
                    schema_version: None,
                    max_deployment_locators_per_query: None,
                    minimum_settlement_tier: Some(tier),
                    max_candidates_per_query: Some(limit),
                    call_deadline_millis: None,
                    retry_initial_backoff_millis: None,
                    retry_backoff_ceiling_millis: None,
                    max_retry_attempts: None,
                });
            let payload = build_seeder_map_discovery_declaration_payload(
                SeederMapDiscoveryDeclarationPayloadOverrides {
                    settings: Some(settings),
                },
            );
            (
                tier,
                limit,
                build_seeder_map_discovery_declaration(&deps, params, payload),
            )
        })
        .collect();

    // Assert
    for (expected_tier, expected_limit, declaration) in results {
        assert_eq!(declaration.max_candidates_per_query(), expected_limit.get());
        let DiscoveryInnerServiceExpectation::SeederMapChainLocators(expectation) =
            declaration.inner_service_expectation()
        else {
            panic!("seeder_map declaration must carry SeederMapChainLocators inner expectation");
        };
        assert_eq!(expectation.minimum_settlement_tier(), expected_tier);
    }
} // build_seeder_map_discovery_declaration_propagates_all_tiers_and_candidate_bounds

/// Covers: SW-02@v2, BS16@v2, BS20@v2, BX09, BX12, BRANCH-SEEDER-MAP-DECLARATION-CONSTRUCT
/// Contract: the produced DiscoveryDeclaration computes DiscoveryMemberOutputForm::ObservedUnfiltered inheriting CommitmentSchemeId from DiscoveryInputSlot::LocatorQuery for all 16 deployment-scoped query forms across both output codecs while refusing all 8 RootOnly query forms.
/// Arrange: the default seeder_map DiscoveryDeclaration and all 24 DiscoveryLocatorQueryForm::ALL variants across both SwarmCodecKind::ALL codecs.
/// Act: evaluate accepts_query_form and compute_member_output_form across every (query_form, codec_kind) pair.
/// Assert: every deployment-scoped form returns Some(ObservedUnfiltered) inheriting scheme_id from LocatorQuery, while every RootOnly form is unaccepted and returns None.
#[test]
fn produced_declaration_inherits_scheme_id_on_deployment_forms_and_refuses_root_only() {
    // Arrange
    let declaration = build_default_seeder_map_discovery_declaration();

    // Act
    let decl_ref = &declaration;
    let evaluations: Vec<_> = DiscoveryLocatorQueryForm::ALL
        .into_iter()
        .flat_map(|query_form| {
            SwarmCodecKind::ALL.into_iter().map(move |codec_kind| {
                let accepted = decl_ref.accepts_query_form(query_form);
                let output_form =
                    decl_ref.compute_member_output_form(ComputeMemberOutputFormParams {
                        query_form,
                        output_codec_kind: codec_kind,
                    });
                (query_form, codec_kind, accepted, output_form)
            })
        })
        .collect();

    // Assert
    for (query_form, codec_kind, accepted, output_form) in evaluations {
        if query_form.is_deployment_scoped() {
            assert!(accepted);
            let expected = DiscoveryMemberOutputForm::ObservedUnfiltered {
                source: DiscoveryIdentifier::SeederMap,
                scheme_id: query_form.scheme_id(),
                codec_kind,
            };
            assert_eq!(output_form, Some(expected));
            if let Some(computed) = output_form {
                assert_eq!(
                    computed.inherited_scheme_slot(),
                    DiscoveryInputSlot::LocatorQuery
                );
            }
        } else {
            assert!(!accepted);
            assert_eq!(output_form, None);
        }
    }
} // produced_declaration_inherits_scheme_id_on_deployment_forms_and_refuses_root_only

/// Covers: SW-02@v2, BS16@v2, BS20@v2, BRANCH-SEEDER-MAP-DECLARATION-CONSTRUCT
/// Contract: build_default_seeder_map_discovery_declaration and mock_build_seeder_map_discovery_declaration conform to the default declaration and SeederMapDiscoveryDeclarationFn signature.
/// Arrange: default deps, params, payload, and mock_build_seeder_map_discovery_declaration typed as SeederMapDiscoveryDeclarationFn.
/// Act: invoke build_seeder_map_discovery_declaration, build_default_seeder_map_discovery_declaration, and mock_build_seeder_map_discovery_declaration.
/// Assert: all three produce identical DiscoveryDeclaration values.
#[test]
fn default_builder_and_mock_match_production_declaration() {
    // Arrange
    let deps = build_seeder_map_discovery_declaration_deps(Default::default());
    let params = build_seeder_map_discovery_declaration_params(Default::default());
    let payload = build_seeder_map_discovery_declaration_payload(Default::default());
    let mock_fn: SeederMapDiscoveryDeclarationFn = mock_build_seeder_map_discovery_declaration;

    // Act
    let direct = build_seeder_map_discovery_declaration(&deps, params, payload);
    let default_built = build_default_seeder_map_discovery_declaration();
    let mocked = mock_fn(&deps, params, payload);

    // Assert
    assert_eq!(default_built, direct);
    assert_eq!(mocked, direct);
} // default_builder_and_mock_match_production_declaration
