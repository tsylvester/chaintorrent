//! Unit tests covering static PEX member-declaration constants, `build_pex_discovery_declaration`,
//! `BitTorrentV1`-only accepted query forms, `ObservedUnfiltered` output-form inheritance,
//! `max_candidates_per_query` derivation, and `test-support` builders/mock for [`super`].

use std::collections::BTreeSet;

use discovery_port::declaration::{
    ComputeMemberOutputFormParamsOverrides, DiscoveryCrashRepetition, DiscoveryEffectPosture,
    DiscoveryIdentifier, DiscoveryInnerServiceExpectation, DiscoveryInputSlot,
    DiscoveryLocatorQueryForm, DiscoveryMemberOutputForm, DiscoveryPerSourceCandidateLimit,
    DiscoveryPerSourceCandidateLimitOverrides, build_compute_member_output_form_params,
    build_discovery_per_source_candidate_limit,
};
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, ParameterSetDigestFormDescriptor,
};
use protocol_products::merkle_commitment::CommitmentSchemeId;
use protocol_products::swarm_locators::{
    CandidatePeerPolicy, DiscoverySourceId, SwarmCodecKind, SwarmLocatorKind, SwarmLocatorScope,
};

use crate::settings::{
    DEFAULT_MAX_CANDIDATES_PER_QUERY, PexDiscoverySettings, PexDiscoverySettingsOverrides,
    build_pex_discovery_settings,
};

use super::{
    PEX_ACCEPTED_QUERY_FORMS, PEX_CRASH_REPETITION, PEX_DISCOVERY_IDENTIFIER, PEX_EFFECT_POSTURE,
    PEX_EMISSION_POLICY, PEX_PRIMARY_ACCEPTED_QUERY_FORM, PEX_PRIMARY_OUTPUT_CODEC,
    PEX_SUPPORTED_OUTPUT_CODECS, PexDiscoveryDeclarationDepsOverrides, PexDiscoveryDeclarationFn,
    PexDiscoveryDeclarationParamsOverrides, PexDiscoveryDeclarationPayloadOverrides,
    build_default_pex_discovery_declaration, build_pex_discovery_declaration,
    build_pex_discovery_declaration_deps, build_pex_discovery_declaration_params,
    build_pex_discovery_declaration_payload, mock_build_pex_discovery_declaration,
};

/// Covers: SW-02@v2, BRANCH-PEX-DECLARATION-CONSTRUCT
/// Contract: static PEX declaration constants bind DiscoveryIdentifier::Pex (mapping bijectively to DiscoverySourceId::Pex), ObservedUnfiltered emission, ReadOnlyNonIrreversible posture, SafeIdempotentRetry crash repetition, both canonical output codecs, and exactly the 12 BitTorrentV1 DiscoveryLocatorQueryForm variants in strictly ascending Ord order while excluding all 12 MerkleStreamNative variants.
/// Arrange: static PEX constants and DiscoveryLocatorQueryForm::ALL.
/// Act: partition DiscoveryLocatorQueryForm::ALL by SwarmLocatorKind, verify adjacent Ord ordering on PEX_ACCEPTED_QUERY_FORMS, and inspect every static constant.
/// Assert: PEX_ACCEPTED_QUERY_FORMS equals the 12 BitTorrentV1 variants in strictly ascending Ord order, contains PEX_PRIMARY_ACCEPTED_QUERY_FORM, excludes all 12 MerkleStreamNative variants, and every scalar constant matches SW-02@v2.
#[test]
fn static_pex_constants_match_bittorrent_v1_query_forms_and_posture() {
    // Arrange
    let expected_bt_v1: Vec<DiscoveryLocatorQueryForm> = DiscoveryLocatorQueryForm::ALL
        .into_iter()
        .filter(|form| form.locator_kind() == SwarmLocatorKind::BitTorrentV1)
        .collect();
    let merkle_native: Vec<DiscoveryLocatorQueryForm> = DiscoveryLocatorQueryForm::ALL
        .into_iter()
        .filter(|form| form.locator_kind() == SwarmLocatorKind::MerkleStreamNative)
        .collect();

    // Act
    let strictly_ascending = PEX_ACCEPTED_QUERY_FORMS
        .windows(2)
        .all(|pair| pair[0] < pair[1]);
    let ordered_via_set: Vec<DiscoveryLocatorQueryForm> = PEX_ACCEPTED_QUERY_FORMS
        .iter()
        .rev()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    // Assert
    assert_eq!(PEX_DISCOVERY_IDENTIFIER, DiscoveryIdentifier::Pex);
    assert_eq!(PEX_DISCOVERY_IDENTIFIER.source_id(), DiscoverySourceId::Pex);
    assert_eq!(
        DiscoveryIdentifier::from_source_id(DiscoverySourceId::Pex),
        PEX_DISCOVERY_IDENTIFIER
    );
    assert_eq!(PEX_EMISSION_POLICY, CandidatePeerPolicy::ObservedUnfiltered);
    assert_eq!(
        PEX_EFFECT_POSTURE,
        DiscoveryEffectPosture::ReadOnlyNonIrreversible
    );
    assert_eq!(
        PEX_CRASH_REPETITION,
        DiscoveryCrashRepetition::SafeIdempotentRetry
    );
    assert_eq!(
        PEX_PRIMARY_ACCEPTED_QUERY_FORM,
        DiscoveryLocatorQueryForm::RootOnly {
            locator_kind: SwarmLocatorKind::BitTorrentV1,
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: SwarmCodecKind::FieldFrame,
        }
    );
    assert_eq!(PEX_ACCEPTED_QUERY_FORMS.len(), 12);
    assert_eq!(expected_bt_v1.len(), 12);
    assert_eq!(merkle_native.len(), 12);
    assert!(strictly_ascending);
    assert_eq!(
        PEX_ACCEPTED_QUERY_FORMS.as_slice(),
        expected_bt_v1.as_slice()
    );
    assert_eq!(
        ordered_via_set.as_slice(),
        PEX_ACCEPTED_QUERY_FORMS.as_slice()
    );
    assert!(PEX_ACCEPTED_QUERY_FORMS.contains(&PEX_PRIMARY_ACCEPTED_QUERY_FORM));
    for native_form in merkle_native {
        assert!(!PEX_ACCEPTED_QUERY_FORMS.contains(&native_form));
    }
    for form in PEX_ACCEPTED_QUERY_FORMS {
        match form.scope() {
            SwarmLocatorScope::RootOnly => {
                assert_eq!(form.deployment_id_form(), None);
                assert_eq!(form.parameter_set_digest_form(), None);
            }
            SwarmLocatorScope::DeploymentCiphertext => {
                assert_eq!(
                    form.deployment_id_form(),
                    Some(DeploymentIdFormDescriptor::CanonicalBytes64)
                );
                assert_eq!(form.parameter_set_digest_form(), None);
            }
            SwarmLocatorScope::DeploymentSidecar => {
                assert_eq!(
                    form.deployment_id_form(),
                    Some(DeploymentIdFormDescriptor::CanonicalBytes64)
                );
                assert_eq!(
                    form.parameter_set_digest_form(),
                    Some(ParameterSetDigestFormDescriptor::CanonicalBytes64)
                );
            }
        }
    }
    assert_eq!(PEX_PRIMARY_OUTPUT_CODEC, SwarmCodecKind::FieldFrame);
    assert_eq!(PEX_SUPPORTED_OUTPUT_CODECS, SwarmCodecKind::ALL);
} // static_pex_constants_match_bittorrent_v1_query_forms_and_posture

/// Covers: SW-02@v2, BRANCH-PEX-DECLARATION-CONSTRUCT
/// Contract: build_pex_discovery_declaration conforms to PexDiscoveryDeclarationFn, binds DiscoveryIdentifier::Pex with DiscoveryInnerServiceExpectation::None, ReadOnlyNonIrreversible, SafeIdempotentRetry, can_raise_post_admission_failure == true, ObservedUnfiltered emission, both output codecs, exact 12 BitTorrentV1 accepted query forms (refusing all 12 MerkleStreamNative forms), and inherits CommitmentSchemeId from DiscoveryInputSlot::LocatorQuery into DiscoveryMemberOutputForm::ObservedUnfiltered.
/// Arrange: built fieldless deps/params, default settings payload, and PexDiscoveryDeclarationFn binding.
/// Act: invoke build_pex_discovery_declaration and evaluate accepts_query_form and compute_member_output_form across all 24 DiscoveryLocatorQueryForm variants and both SwarmCodecKind variants.
/// Assert: every declaration invariant holds, all 12 BitTorrentV1 forms produce ObservedUnfiltered member output forms inheriting scheme_id from LocatorQuery, and all 12 MerkleStreamNative forms are refused with None.
#[test]
fn build_pex_discovery_declaration_binds_all_invariants_and_refuses_merkle_native() {
    // Arrange
    let deps = build_pex_discovery_declaration_deps(PexDiscoveryDeclarationDepsOverrides {});
    let params = build_pex_discovery_declaration_params(PexDiscoveryDeclarationParamsOverrides {});
    let payload =
        build_pex_discovery_declaration_payload(PexDiscoveryDeclarationPayloadOverrides::default());
    let func: PexDiscoveryDeclarationFn = build_pex_discovery_declaration;

    // Act
    let declaration = func(&deps, params, payload);

    // Assert
    assert_eq!(declaration.identifier(), DiscoveryIdentifier::Pex);
    assert_eq!(
        declaration.inner_service_expectation(),
        &DiscoveryInnerServiceExpectation::None
    );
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
        declaration.accepted_query_forms(),
        &BTreeSet::from(PEX_ACCEPTED_QUERY_FORMS)
    );
    assert_eq!(
        declaration.supported_output_codecs(),
        &BTreeSet::from(PEX_SUPPORTED_OUTPUT_CODECS)
    );
    assert_eq!(
        declaration.max_candidates_per_query(),
        DEFAULT_MAX_CANDIDATES_PER_QUERY
    );

    for query_form in DiscoveryLocatorQueryForm::ALL {
        let expected_accepted = query_form.locator_kind() == SwarmLocatorKind::BitTorrentV1;
        assert_eq!(
            declaration.accepts_query_form(query_form),
            expected_accepted
        );
        for output_codec_kind in SwarmCodecKind::ALL {
            let computed = declaration.compute_member_output_form(
                build_compute_member_output_form_params(ComputeMemberOutputFormParamsOverrides {
                    query_form: Some(query_form),
                    output_codec_kind: Some(output_codec_kind),
                }),
            );
            if expected_accepted {
                let expected = DiscoveryMemberOutputForm::ObservedUnfiltered {
                    source: DiscoveryIdentifier::Pex,
                    scheme_id: query_form.scheme_id(),
                    codec_kind: output_codec_kind,
                };
                assert_eq!(computed, Some(expected));
                assert_eq!(
                    expected.inherited_scheme_slot(),
                    DiscoveryInputSlot::LocatorQuery
                );
            } else {
                assert_eq!(computed, None);
            }
        }
    }
} // build_pex_discovery_declaration_binds_all_invariants_and_refuses_merkle_native

/// Covers: SW-02@v2, BRANCH-PEX-DECLARATION-CONSTRUCT
/// Contract: build_pex_discovery_declaration derives max_candidates_per_query verbatim from payload.settings.max_candidates_per_query() across boundary and interior DiscoveryPerSourceCandidateLimit values (1, 64, 128, 256).
/// Arrange: fieldless deps/params and admitted PexDiscoverySettings instances at MIN (1), default (64), interior (128), and MAX (256) candidate limits.
/// Act: invoke build_pex_discovery_declaration for each settings instance.
/// Assert: each returned DiscoveryDeclaration reports max_candidates_per_query() equal to payload.settings.max_candidates_per_query().get() while preserving identical identifier and accepted_query_forms.
#[test]
fn build_pex_discovery_declaration_derives_candidate_limit_verbatim_from_settings() {
    // Arrange
    let deps = build_pex_discovery_declaration_deps(PexDiscoveryDeclarationDepsOverrides {});
    let params = build_pex_discovery_declaration_params(PexDiscoveryDeclarationParamsOverrides {});
    let cases = [
        DiscoveryPerSourceCandidateLimit::MIN,
        PexDiscoverySettings::defaults().max_candidates_per_query(),
        build_discovery_per_source_candidate_limit(DiscoveryPerSourceCandidateLimitOverrides {
            limit: Some(128),
        }),
        DiscoveryPerSourceCandidateLimit::MAX,
    ]
    .map(|limit| {
        let settings = build_pex_discovery_settings(PexDiscoverySettingsOverrides {
            max_candidates_per_query: Some(limit),
            ..Default::default()
        });
        let payload =
            build_pex_discovery_declaration_payload(PexDiscoveryDeclarationPayloadOverrides {
                settings: Some(settings),
            });
        (limit, payload)
    });

    // Act
    let results = cases.map(|(limit, payload)| {
        (
            limit,
            build_pex_discovery_declaration(&deps, params, payload),
        )
    });

    // Assert
    for (limit, declaration) in results {
        assert_eq!(declaration.max_candidates_per_query(), limit.get());
        assert_eq!(declaration.identifier(), DiscoveryIdentifier::Pex);
        assert_eq!(declaration.accepted_query_forms().len(), 12);
    }
} // build_pex_discovery_declaration_derives_candidate_limit_verbatim_from_settings

/// Covers: SW-02@v2, BRANCH-PEX-DECLARATION-CONSTRUCT
/// Contract: build_default_pex_discovery_declaration matches build_pex_discovery_declaration over PexDiscoverySettings::defaults() verbatim, and mock_build_pex_discovery_declaration conforms to PexDiscoveryDeclarationFn returning the default declaration.
/// Arrange: built deps/params, default payload, a non-default 16-candidate payload, and mock_build_pex_discovery_declaration bound to PexDiscoveryDeclarationFn.
/// Act: invoke build_pex_discovery_declaration on defaults, build_default_pex_discovery_declaration, and mock_build_pex_discovery_declaration on the non-default payload.
/// Assert: all three produce the exact same DiscoveryDeclaration over PexDiscoverySettings::defaults().
#[test]
fn test_support_default_builder_and_mock_match_production_default_declaration() {
    // Arrange
    let deps = build_pex_discovery_declaration_deps(PexDiscoveryDeclarationDepsOverrides {});
    let params = build_pex_discovery_declaration_params(PexDiscoveryDeclarationParamsOverrides {});
    let default_payload =
        build_pex_discovery_declaration_payload(PexDiscoveryDeclarationPayloadOverrides::default());
    let custom_payload =
        build_pex_discovery_declaration_payload(PexDiscoveryDeclarationPayloadOverrides {
            settings: Some(build_pex_discovery_settings(
                PexDiscoverySettingsOverrides {
                    max_candidates_per_query: Some(build_discovery_per_source_candidate_limit(
                        DiscoveryPerSourceCandidateLimitOverrides { limit: Some(16) },
                    )),
                    ..Default::default()
                },
            )),
        });
    let mock_fn: PexDiscoveryDeclarationFn = mock_build_pex_discovery_declaration;

    // Act
    let prod_default = build_pex_discovery_declaration(&deps, params, default_payload);
    let built_default = build_default_pex_discovery_declaration();
    let mock_result = mock_fn(&deps, params, custom_payload);

    // Assert
    assert_eq!(built_default, prod_default);
    assert_eq!(mock_result, built_default);
} // test_support_default_builder_and_mock_match_production_default_declaration
