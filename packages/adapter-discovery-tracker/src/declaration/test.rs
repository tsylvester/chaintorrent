//! Unit tests covering static HTTP/UDP tracker declaration constants,
//! `build_tracker_discovery_declaration`, output-form inheritance, `MerkleStreamNative`
//! exclusion, and `test-support` builders/mocks for [`super`].

use std::collections::BTreeSet;

use discovery_port::declaration::{
    ComputeMemberOutputFormParams, DiscoveryCrashRepetition, DiscoveryDeclaration,
    DiscoveryDeclarationSpecParams, DiscoveryDeclaredMember, DiscoveryEffectPosture,
    DiscoveryIdentifier, DiscoveryInnerServiceExpectation, DiscoveryInputSlot,
    DiscoveryLocatorQueryForm, DiscoveryMemberOutputForm, DiscoveryPerSourceCandidateLimit,
    DiscoveryPerSourceCandidateLimitOverrides, build_discovery_per_source_candidate_limit,
};
use protocol_products::merkle_commitment::CommitmentSchemeId;
use protocol_products::swarm_locators::{
    CandidatePeerPolicy, DiscoverySourceId, SwarmCodecKind, SwarmLocatorKind,
};

use crate::settings::{
    DEFAULT_MAX_CANDIDATES_PER_QUERY, TrackerDiscoverySettings, TrackerDiscoverySettingsOverrides,
    build_tracker_discovery_settings,
};

use super::{
    TRACKER_ACCEPTED_QUERY_FORMS, TRACKER_CRASH_REPETITION, TRACKER_DISCOVERY_IDENTIFIER,
    TRACKER_EFFECT_POSTURE, TRACKER_EMISSION_POLICY, TRACKER_PRIMARY_ACCEPTED_QUERY_FORM,
    TRACKER_PRIMARY_OUTPUT_CODEC, TRACKER_SUPPORTED_OUTPUT_CODECS, TrackerDiscoveryDeclarationFn,
    TrackerDiscoveryDeclarationPayloadOverrides, build_default_tracker_discovery_declaration,
    build_tracker_discovery_declaration, build_tracker_discovery_declaration_deps,
    build_tracker_discovery_declaration_params, build_tracker_discovery_declaration_payload,
    mock_build_tracker_discovery_declaration,
};

/// Covers: SW-02@v2, BRANCH-TRACKER-DECLARATION-CONSTRUCT
/// Contract: static HTTP/UDP tracker declaration constants bind DiscoveryIdentifier::Tracker, ObservedUnfiltered emission, ReadOnlyNonIrreversible effect posture, SafeIdempotentRetry crash repetition, FieldFrame/EvmAbi output codecs, and all 12 BitTorrentV1 query forms in strictly ascending Ord order while excluding all 12 MerkleStreamNative forms.
/// Arrange: DiscoveryLocatorQueryForm::ALL and the static tracker declaration constants.
/// Act: filter DiscoveryLocatorQueryForm::ALL for BitTorrentV1 variants, collect reversed TRACKER_ACCEPTED_QUERY_FORMS into a BTreeSet, and project source_id() on TRACKER_DISCOVERY_IDENTIFIER.
/// Assert: identifier maps to DiscoverySourceId::Tracker, policy/posture/codec constants match specification, primary form equals TRACKER_ACCEPTED_QUERY_FORMS[0], and TRACKER_ACCEPTED_QUERY_FORMS is strictly ascending and equals all 12 BitTorrentV1 query forms with zero MerkleStreamNative variants.
#[test]
fn tracker_declaration_constants_and_query_forms_match_specification() {
    // Arrange
    let expected_bt_v1_forms: Vec<DiscoveryLocatorQueryForm> = DiscoveryLocatorQueryForm::ALL
        .into_iter()
        .filter(|form| form.locator_kind() == SwarmLocatorKind::BitTorrentV1)
        .collect();

    // Act
    let source_id = TRACKER_DISCOVERY_IDENTIFIER.source_id();
    let strictly_ascending = TRACKER_ACCEPTED_QUERY_FORMS
        .windows(2)
        .all(|pair| pair[0] < pair[1]);
    let ordered_from_reversed: Vec<DiscoveryLocatorQueryForm> = TRACKER_ACCEPTED_QUERY_FORMS
        .iter()
        .rev()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let has_native_stream = TRACKER_ACCEPTED_QUERY_FORMS
        .iter()
        .any(|form| form.locator_kind() == SwarmLocatorKind::MerkleStreamNative);

    // Assert
    assert_eq!(TRACKER_DISCOVERY_IDENTIFIER, DiscoveryIdentifier::Tracker);
    assert_eq!(source_id, DiscoverySourceId::Tracker);
    assert_eq!(
        TRACKER_EMISSION_POLICY,
        CandidatePeerPolicy::ObservedUnfiltered
    );
    assert_eq!(
        TRACKER_EFFECT_POSTURE,
        DiscoveryEffectPosture::ReadOnlyNonIrreversible
    );
    assert_eq!(
        TRACKER_CRASH_REPETITION,
        DiscoveryCrashRepetition::SafeIdempotentRetry
    );
    assert_eq!(
        TRACKER_PRIMARY_ACCEPTED_QUERY_FORM,
        DiscoveryLocatorQueryForm::RootOnly {
            locator_kind: SwarmLocatorKind::BitTorrentV1,
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: SwarmCodecKind::FieldFrame,
        }
    );
    assert_eq!(
        TRACKER_PRIMARY_ACCEPTED_QUERY_FORM,
        TRACKER_ACCEPTED_QUERY_FORMS[0]
    );
    assert_eq!(TRACKER_ACCEPTED_QUERY_FORMS.len(), 12);
    assert!(strictly_ascending);
    assert_eq!(ordered_from_reversed, TRACKER_ACCEPTED_QUERY_FORMS);
    assert_eq!(
        TRACKER_ACCEPTED_QUERY_FORMS.as_slice(),
        expected_bt_v1_forms.as_slice()
    );
    assert!(!has_native_stream);
    assert_eq!(TRACKER_PRIMARY_OUTPUT_CODEC, SwarmCodecKind::FieldFrame);
    assert_eq!(TRACKER_SUPPORTED_OUTPUT_CODECS, SwarmCodecKind::ALL);
} // tracker_declaration_constants_and_query_forms_match_specification

/// Covers: SW-02@v2, BRANCH-TRACKER-DECLARATION-CONSTRUCT
/// Contract: build_tracker_discovery_declaration constructs a validated DiscoveryDeclaration via DiscoveryDeclaration::from_spec binding DiscoveryIdentifier::Tracker, DiscoveryInnerServiceExpectation::None, ReadOnlyNonIrreversible, SafeIdempotentRetry, post-admission failure capability, ObservedUnfiltered emission, all 12 BitTorrentV1 query forms, both output codecs, and the exact settings max_candidates_per_query limit.
/// Arrange: built deps, params, TrackerDiscoveryDeclarationFn pointer, and admitted TrackerDiscoverySettings at MIN (1), default (64), interior (42), and MAX (256) per-query candidate limits.
/// Act: invoke build_tracker_discovery_declaration across all four candidate-limit settings and construct the reference DiscoveryDeclaration::from_spec for comparison.
/// Assert: each returned declaration matches every static invariant, binds max_candidates_per_query verbatim to settings.max_candidates_per_query().get(), and equals DiscoveryDeclaration::from_spec.
#[test]
fn build_tracker_discovery_declaration_binds_all_static_invariants_and_settings_ceiling() {
    // Arrange
    let deps = build_tracker_discovery_declaration_deps(Default::default());
    let params = build_tracker_discovery_declaration_params(Default::default());
    let producer: TrackerDiscoveryDeclarationFn = build_tracker_discovery_declaration;
    let limits = [
        DiscoveryPerSourceCandidateLimit::MIN,
        build_discovery_per_source_candidate_limit(DiscoveryPerSourceCandidateLimitOverrides {
            limit: Some(42),
        }),
        build_discovery_per_source_candidate_limit(DiscoveryPerSourceCandidateLimitOverrides {
            limit: Some(DEFAULT_MAX_CANDIDATES_PER_QUERY),
        }),
        DiscoveryPerSourceCandidateLimit::MAX,
    ];
    let expected_forms = BTreeSet::from(TRACKER_ACCEPTED_QUERY_FORMS);
    let expected_codecs = BTreeSet::from(TRACKER_SUPPORTED_OUTPUT_CODECS);

    // Act
    let results: Vec<(
        DiscoveryPerSourceCandidateLimit,
        DiscoveryDeclaration,
        DiscoveryDeclaration,
    )> = limits
        .into_iter()
        .map(|limit| {
            let settings = build_tracker_discovery_settings(TrackerDiscoverySettingsOverrides {
                max_candidates_per_query: Some(limit),
                ..Default::default()
            });
            let payload = build_tracker_discovery_declaration_payload(
                TrackerDiscoveryDeclarationPayloadOverrides {
                    settings: Some(settings),
                },
            );
            let actual = producer(&deps, params, payload);
            let expected = DiscoveryDeclaration::from_spec(DiscoveryDeclarationSpecParams {
                member: DiscoveryDeclaredMember::Tracker,
                primary_accepted_query_form: TRACKER_PRIMARY_ACCEPTED_QUERY_FORM,
                additional_accepted_query_forms: BTreeSet::from(TRACKER_ACCEPTED_QUERY_FORMS),
                emission_policy: TRACKER_EMISSION_POLICY,
                primary_output_codec: TRACKER_PRIMARY_OUTPUT_CODEC,
                additional_output_codecs: BTreeSet::from(TRACKER_SUPPORTED_OUTPUT_CODECS),
                max_candidates_per_query: limit,
                effect_posture: TRACKER_EFFECT_POSTURE,
                crash_repetition: TRACKER_CRASH_REPETITION,
            });
            (limit, actual, expected)
        })
        .collect();

    // Assert
    for (limit, actual, expected) in results {
        assert_eq!(actual, expected);
        assert_eq!(actual.identifier(), DiscoveryIdentifier::Tracker);
        assert_eq!(
            actual.inner_service_expectation(),
            &DiscoveryInnerServiceExpectation::None
        );
        assert_eq!(
            actual.effect_posture(),
            DiscoveryEffectPosture::ReadOnlyNonIrreversible
        );
        assert_eq!(
            actual.crash_repetition(),
            DiscoveryCrashRepetition::SafeIdempotentRetry
        );
        assert!(actual.can_raise_post_admission_failure());
        assert_eq!(
            actual.emission_policy(),
            CandidatePeerPolicy::ObservedUnfiltered
        );
        assert_eq!(actual.accepted_query_forms(), &expected_forms);
        assert_eq!(actual.supported_output_codecs(), &expected_codecs);
        assert_eq!(actual.max_candidates_per_query(), limit.get());
    }
} // build_tracker_discovery_declaration_binds_all_static_invariants_and_settings_ceiling

/// Covers: SW-02@v2, BRANCH-TRACKER-DECLARATION-CONSTRUCT
/// Contract: the produced tracker DiscoveryDeclaration accepts all 12 BitTorrentV1 query forms inheriting CommitmentSchemeId from DiscoveryInputSlot::LocatorQuery into DiscoveryMemberOutputForm::ObservedUnfiltered across both FieldFrame and EvmAbi codecs, and refuses all 12 MerkleStreamNative query forms.
/// Arrange: built tracker DiscoveryDeclaration over default settings and the Cartesian product of all 24 DiscoveryLocatorQueryForm::ALL variants with both SwarmCodecKind::ALL codecs.
/// Act: evaluate accepts_query_form and compute_member_output_form across all 24 query forms and both output codecs.
/// Assert: all 12 BitTorrentV1 forms return true and Some(ObservedUnfiltered { source: Tracker, scheme_id, codec_kind }) inheriting from DiscoveryInputSlot::LocatorQuery, while all 12 MerkleStreamNative forms return false and None.
#[test]
fn build_tracker_discovery_declaration_computes_output_forms_and_refuses_merkle_stream_native() {
    // Arrange
    let deps = build_tracker_discovery_declaration_deps(Default::default());
    let params = build_tracker_discovery_declaration_params(Default::default());
    let payload = build_tracker_discovery_declaration_payload(Default::default());
    let declaration = build_tracker_discovery_declaration(&deps, params, payload);
    let declaration_ref = &declaration;

    // Act
    let evaluations: Vec<(
        DiscoveryLocatorQueryForm,
        SwarmCodecKind,
        bool,
        Option<DiscoveryMemberOutputForm>,
    )> = DiscoveryLocatorQueryForm::ALL
        .into_iter()
        .flat_map(|query_form| {
            SwarmCodecKind::ALL
                .into_iter()
                .map(move |output_codec_kind| {
                    let accepted = declaration_ref.accepts_query_form(query_form);
                    let output_form =
                        declaration_ref.compute_member_output_form(ComputeMemberOutputFormParams {
                            query_form,
                            output_codec_kind,
                        });
                    (query_form, output_codec_kind, accepted, output_form)
                })
        })
        .collect();

    // Assert
    let mut accepted_count = 0_usize;
    let mut refused_count = 0_usize;
    for (query_form, output_codec_kind, accepted, output_form) in evaluations {
        match query_form.locator_kind() {
            SwarmLocatorKind::BitTorrentV1 => {
                accepted_count = accepted_count.saturating_add(1);
                assert!(accepted);
                let expected = DiscoveryMemberOutputForm::ObservedUnfiltered {
                    source: DiscoveryIdentifier::Tracker,
                    scheme_id: query_form.scheme_id(),
                    codec_kind: output_codec_kind,
                };
                assert_eq!(output_form, Some(expected));
                assert_eq!(
                    expected.inherited_scheme_slot(),
                    DiscoveryInputSlot::LocatorQuery
                );
            }
            SwarmLocatorKind::MerkleStreamNative => {
                refused_count = refused_count.saturating_add(1);
                assert!(!accepted);
                assert_eq!(output_form, None);
            }
        }
    }
    assert_eq!(accepted_count, 24);
    assert_eq!(refused_count, 24);
} // build_tracker_discovery_declaration_computes_output_forms_and_refuses_merkle_stream_native

/// Covers: SW-02@v2, BRANCH-TRACKER-DECLARATION-CONSTRUCT
/// Contract: build_default_tracker_discovery_declaration constructs the default tracker declaration over TrackerDiscoverySettings::defaults(), and mock_build_tracker_discovery_declaration conforms to TrackerDiscoveryDeclarationFn returning the default declaration.
/// Arrange: built deps, params, default payload, custom-limit payload (limit = 16), and mock_build_tracker_discovery_declaration bound to TrackerDiscoveryDeclarationFn.
/// Act: invoke build_default_tracker_discovery_declaration, build_tracker_discovery_declaration over TrackerDiscoverySettings::defaults(), and mock_build_tracker_discovery_declaration over the custom payload.
/// Assert: default builder equals production declaration over TrackerDiscoverySettings::defaults() with DEFAULT_MAX_CANDIDATES_PER_QUERY, and the function mock returns the same default declaration.
#[test]
fn test_support_builders_and_mock_conform_to_declaration_surface() {
    // Arrange
    let deps = build_tracker_discovery_declaration_deps(Default::default());
    let params = build_tracker_discovery_declaration_params(Default::default());
    let default_payload =
        build_tracker_discovery_declaration_payload(TrackerDiscoveryDeclarationPayloadOverrides {
            settings: Some(TrackerDiscoverySettings::defaults()),
        });
    let custom_settings = build_tracker_discovery_settings(TrackerDiscoverySettingsOverrides {
        max_candidates_per_query: Some(build_discovery_per_source_candidate_limit(
            DiscoveryPerSourceCandidateLimitOverrides { limit: Some(16) },
        )),
        ..Default::default()
    });
    let custom_payload =
        build_tracker_discovery_declaration_payload(TrackerDiscoveryDeclarationPayloadOverrides {
            settings: Some(custom_settings),
        });
    let mock_fn: TrackerDiscoveryDeclarationFn = mock_build_tracker_discovery_declaration;

    // Act
    let built_default = build_default_tracker_discovery_declaration();
    let expected_default = build_tracker_discovery_declaration(&deps, params, default_payload);
    let mocked = mock_fn(&deps, params, custom_payload);

    // Assert
    assert_eq!(built_default, expected_default);
    assert_eq!(
        built_default.max_candidates_per_query(),
        DEFAULT_MAX_CANDIDATES_PER_QUERY
    );
    assert_eq!(mocked, built_default);
} // test_support_builders_and_mock_conform_to_declaration_surface
