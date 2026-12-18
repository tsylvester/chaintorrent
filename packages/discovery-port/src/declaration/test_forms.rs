//! Unit tests proving closed form-descriptor bijections, scope projections, input-slot scheme inheritance, and canonical closed-set ordering for [`super`].

use std::collections::BTreeSet;

use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, ParameterSetDigestFormDescriptor, SettlementTierIdentifier,
};
use protocol_products::merkle_commitment::CommitmentSchemeId;
use protocol_products::swarm_locators::{
    CandidatePeerForm, CandidatePeerPolicy, SwarmCodecKind, SwarmLocatorForm, SwarmLocatorKind,
    SwarmLocatorScope,
};

use super::{
    DeploymentScopedLocatorForm, DiscoveryAdmittedPeerPolicy, DiscoveryAggregatedCandidateLimit,
    DiscoveryAggregatedCandidateLimitOverrides, DiscoveryCandidatePeerSetForm,
    DiscoveryCrashRepetition, DiscoveryDeclarationDomain, DiscoveryDeclaredMember,
    DiscoveryEffectPosture, DiscoveryIdentifier, DiscoveryInputSlot, DiscoveryLocatorQueryForm,
    DiscoveryMemberOutputForm, DiscoveryOutputSlot, DiscoveryPerSourceCandidateLimit,
    DiscoveryPerSourceCandidateLimitOverrides, SeederMapInnerChainReadExpectationOverrides,
    SwarmLocatorFormNarrowing, build_discovery_aggregated_candidate_limit,
    build_discovery_per_source_candidate_limit, build_seeder_map_inner_chain_read_expectation,
};

/// Covers: BS20@v2, BRANCH-QUERY-FORM-SWARM-BIJECTION
/// Contract: DiscoveryLocatorQueryForm::from_swarm_locator_form and swarm_locator_form form a total bijection across all 24 closed variants.
/// Arrange: SwarmLocatorForm::ALL (24 variants) and DiscoveryLocatorQueryForm::ALL (24 variants).
/// Act: convert every SwarmLocatorForm to DiscoveryLocatorQueryForm and back, and convert every DiscoveryLocatorQueryForm to SwarmLocatorForm and back.
/// Assert: both round-trips preserve every single variant identically and produce 24 distinct elements in each domain.
#[test]
fn discovery_locator_query_form_bijects_all_twenty_four_swarm_locator_forms() {
    // Arrange
    let mut mapped_query_forms = BTreeSet::new();
    let mut mapped_swarm_forms = BTreeSet::new();

    // Act
    for swarm_form in SwarmLocatorForm::ALL {
        let query_form = DiscoveryLocatorQueryForm::from_swarm_locator_form(swarm_form);
        assert_eq!(query_form.swarm_locator_form(), swarm_form);
        mapped_query_forms.insert(query_form);
    }
    for query_form in DiscoveryLocatorQueryForm::ALL {
        let swarm_form = query_form.swarm_locator_form();
        assert_eq!(
            DiscoveryLocatorQueryForm::from_swarm_locator_form(swarm_form),
            query_form
        );
        mapped_swarm_forms.insert(swarm_form);
    }

    // Assert
    assert_eq!(mapped_query_forms.len(), 24);
    assert_eq!(mapped_swarm_forms.len(), 24);
} // discovery_locator_query_form_bijects_all_twenty_four_swarm_locator_forms

/// Covers: BS20@v2, BRANCH-QUERY-FORM-ROOT-ONLY-PROJECTIONS, BRANCH-QUERY-FORM-DEPLOYMENT-SCOPED-PROJECTIONS
/// Contract: DiscoveryLocatorQueryForm projects scope, deployment-scoping flag, identity descriptors, locator_kind, scheme_id, and codec_kind accurately across RootOnly, DeploymentCiphertext, and DeploymentSidecar variants.
/// Arrange: one RootOnly variant, one DeploymentCiphertext variant, and one DeploymentSidecar variant with distinct locator_kind, scheme_id, and codec_kind combinations.
/// Act: evaluate scope(), is_deployment_scoped(), deployment_id_form(), parameter_set_digest_form(), locator_kind(), scheme_id(), and codec_kind() on each.
/// Assert: RootOnly yields (RootOnly, false, None, None), DeploymentCiphertext yields (DeploymentCiphertext, true, Some(CanonicalBytes64), None), and DeploymentSidecar yields (DeploymentSidecar, true, Some(CanonicalBytes64), Some(CanonicalBytes64)).
#[test]
fn discovery_locator_query_form_projects_root_only_and_deployment_scoped_metadata() {
    // Arrange
    let root_only = DiscoveryLocatorQueryForm::RootOnly {
        locator_kind: SwarmLocatorKind::BitTorrentV1,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let ciphertext = DiscoveryLocatorQueryForm::DeploymentCiphertext {
        locator_kind: SwarmLocatorKind::MerkleStreamNative,
        scheme_id: CommitmentSchemeId::Blake3Bao1k,
        codec_kind: SwarmCodecKind::EvmAbi,
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
    };
    let sidecar = DiscoveryLocatorQueryForm::DeploymentSidecar {
        locator_kind: SwarmLocatorKind::BitTorrentV1,
        scheme_id: CommitmentSchemeId::Blake3Bao1k,
        codec_kind: SwarmCodecKind::FieldFrame,
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        parameter_set_digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
    };

    // Act
    let root_scope = root_only.scope();
    let cipher_scope = ciphertext.scope();
    let sidecar_scope = sidecar.scope();

    // Assert
    assert_eq!(root_scope, SwarmLocatorScope::RootOnly);
    assert!(!root_only.is_deployment_scoped());
    assert_eq!(root_only.deployment_id_form(), None);
    assert_eq!(root_only.parameter_set_digest_form(), None);
    assert_eq!(root_only.locator_kind(), SwarmLocatorKind::BitTorrentV1);
    assert_eq!(root_only.scheme_id(), CommitmentSchemeId::CtMerkle512_4kV1);
    assert_eq!(root_only.codec_kind(), SwarmCodecKind::FieldFrame);

    assert_eq!(cipher_scope, SwarmLocatorScope::DeploymentCiphertext);
    assert!(ciphertext.is_deployment_scoped());
    assert_eq!(
        ciphertext.deployment_id_form(),
        Some(DeploymentIdFormDescriptor::CanonicalBytes64)
    );
    assert_eq!(ciphertext.parameter_set_digest_form(), None);
    assert_eq!(
        ciphertext.locator_kind(),
        SwarmLocatorKind::MerkleStreamNative
    );
    assert_eq!(ciphertext.scheme_id(), CommitmentSchemeId::Blake3Bao1k);
    assert_eq!(ciphertext.codec_kind(), SwarmCodecKind::EvmAbi);

    assert_eq!(sidecar_scope, SwarmLocatorScope::DeploymentSidecar);
    assert!(sidecar.is_deployment_scoped());
    assert_eq!(
        sidecar.deployment_id_form(),
        Some(DeploymentIdFormDescriptor::CanonicalBytes64)
    );
    assert_eq!(
        sidecar.parameter_set_digest_form(),
        Some(ParameterSetDigestFormDescriptor::CanonicalBytes64)
    );
    assert_eq!(sidecar.locator_kind(), SwarmLocatorKind::BitTorrentV1);
    assert_eq!(sidecar.scheme_id(), CommitmentSchemeId::Blake3Bao1k);
    assert_eq!(sidecar.codec_kind(), SwarmCodecKind::FieldFrame);
} // discovery_locator_query_form_projects_root_only_and_deployment_scoped_metadata

/// Covers: SW-02@v2, BS16@v2, BRANCH-MEMBER-OUTPUT-FORM-INHERITANCE-AND-PROJECTIONS, BRANCH-CANDIDATE-SET-FORM-INHERITANCE-AND-PROJECTIONS
/// Contract: DiscoveryMemberOutputForm and DiscoveryCandidatePeerSetForm construct all 60 and 8 closed variants respectively, inherit CommitmentSchemeId from DiscoveryInputSlot::LocatorQuery, and project CandidatePeerForm accurately.
/// Arrange: all (DiscoveryIdentifier, CandidatePeerPolicy, CommitmentSchemeId, SwarmCodecKind) tuples and all (DiscoveryAdmittedPeerPolicy, DiscoveryLocatorQueryForm, SwarmCodecKind) tuples.
/// Act: construct forms via from_member_policy, from_admitted_policy, and from_stage_and_query, and read every projection accessor.
/// Assert: all 60 member forms and all 8 stage forms match their ALL sets, record DiscoveryInputSlot::LocatorQuery, and project matching CandidatePeerForm values (with stage forms never emitting ObservedUnfiltered).
#[test]
fn member_output_and_candidate_set_forms_inherit_locator_query_scheme_and_project_peer_forms() {
    // Arrange
    let mut built_member_forms = BTreeSet::new();
    let mut built_stage_forms = BTreeSet::new();

    // Act
    for source in DiscoveryIdentifier::ALL {
        for policy in [
            CandidatePeerPolicy::ObservedUnfiltered,
            CandidatePeerPolicy::LocalNetworkAdmitted,
            CandidatePeerPolicy::GlobalUnicastAdmitted,
        ] {
            for scheme_id in [
                CommitmentSchemeId::CtMerkle512_4kV1,
                CommitmentSchemeId::Blake3Bao1k,
            ] {
                for codec_kind in [SwarmCodecKind::FieldFrame, SwarmCodecKind::EvmAbi] {
                    let form = DiscoveryMemberOutputForm::from_member_policy(
                        source, policy, scheme_id, codec_kind,
                    );
                    assert_eq!(form.source(), source);
                    assert_eq!(form.source_id(), source.source_id());
                    assert_eq!(form.policy(), policy);
                    assert_eq!(form.scheme_id(), scheme_id);
                    assert_eq!(form.codec_kind(), codec_kind);
                    assert_eq!(
                        form.inherited_scheme_slot(),
                        DiscoveryInputSlot::LocatorQuery
                    );
                    assert_eq!(form.candidate_peer_form().policy(), policy);
                    assert_eq!(form.candidate_peer_form().scheme_id(), scheme_id);
                    assert_eq!(form.candidate_peer_form().codec_kind(), codec_kind);
                    built_member_forms.insert(form);
                }
            }
        }
    }

    for admitted_policy in DiscoveryAdmittedPeerPolicy::ALL {
        for query_form in DiscoveryLocatorQueryForm::ALL {
            for codec_kind in [SwarmCodecKind::FieldFrame, SwarmCodecKind::EvmAbi] {
                let direct = DiscoveryCandidatePeerSetForm::from_admitted_policy(
                    admitted_policy,
                    query_form.scheme_id(),
                    codec_kind,
                );
                let inherited = DiscoveryCandidatePeerSetForm::from_stage_and_query(
                    admitted_policy,
                    query_form,
                    codec_kind,
                );
                assert_eq!(inherited, direct);
                assert_eq!(inherited.admitted_policy(), admitted_policy);
                assert_eq!(
                    inherited.policy(),
                    admitted_policy.to_candidate_peer_policy()
                );
                assert_ne!(inherited.policy(), CandidatePeerPolicy::ObservedUnfiltered);
                assert_eq!(inherited.scheme_id(), query_form.scheme_id());
                assert_eq!(inherited.codec_kind(), codec_kind);
                assert_eq!(
                    inherited.inherited_scheme_slot(),
                    DiscoveryInputSlot::LocatorQuery
                );
                let expected_peer_form = match admitted_policy {
                    DiscoveryAdmittedPeerPolicy::LocalNetwork => {
                        CandidatePeerForm::LocalNetworkAdmitted {
                            scheme_id: query_form.scheme_id(),
                            codec_kind,
                        }
                    }
                    DiscoveryAdmittedPeerPolicy::GlobalUnicast => {
                        CandidatePeerForm::GlobalUnicastAdmitted {
                            scheme_id: query_form.scheme_id(),
                            codec_kind,
                        }
                    }
                };
                assert_eq!(inherited.candidate_peer_form(), expected_peer_form);
                built_stage_forms.insert(inherited);
            }
        }
    }

    // Assert
    assert_eq!(
        built_member_forms.into_iter().collect::<Vec<_>>(),
        DiscoveryMemberOutputForm::ALL
    );
    assert_eq!(
        built_stage_forms.into_iter().collect::<Vec<_>>(),
        DiscoveryCandidatePeerSetForm::ALL
    );
} // member_output_and_candidate_set_forms_inherit_locator_query_scheme_and_project_peer_forms

/// Covers: BS16@v2, BS20@v2, BRANCH-DEPLOYMENT-SCOPED-LOCATOR-FORM-BIJECTION-AND-NARROWING
/// Contract: DeploymentScopedLocatorForm::ALL widens bijectively onto the 16 deployment-scoped SwarmLocatorForm and DiscoveryLocatorQueryForm variants with zero RootOnly output, and narrow_swarm_locator_form partitions all 24 SwarmLocatorForm variants into 8 RootOnly and 16 DeploymentScoped outcomes.
/// Arrange: DeploymentScopedLocatorForm::ALL (16 variants) and SwarmLocatorForm::ALL (24 variants).
/// Act: widen every DeploymentScopedLocatorForm via to_swarm_locator_form and to_discovery_query_form, and narrow every SwarmLocatorForm via narrow_swarm_locator_form.
/// Assert: all 16 widened forms are deployment-scoped and round-trip through narrow_swarm_locator_form, while narrow_swarm_locator_form yields exactly 8 RootOnly and 16 DeploymentScoped variants matching DeploymentScopedLocatorForm::ALL.
#[test]
fn deployment_scoped_locator_form_partitions_swarm_forms_and_widens_without_root_only() {
    // Arrange
    let mut root_only_partition = Vec::new();
    let mut deployment_partition = Vec::new();
    let mut widened_swarm_set = BTreeSet::new();
    let mut widened_query_set = BTreeSet::new();

    // Act
    for scoped in DeploymentScopedLocatorForm::ALL {
        let swarm_form = scoped.to_swarm_locator_form();
        let query_form = scoped.to_discovery_query_form();
        widened_swarm_set.insert(swarm_form);
        widened_query_set.insert(query_form);
        assert_ne!(swarm_form.scope(), SwarmLocatorScope::RootOnly);
        assert!(query_form.is_deployment_scoped());
        assert_eq!(query_form.swarm_locator_form(), swarm_form);
        assert_eq!(
            DeploymentScopedLocatorForm::narrow_swarm_locator_form(swarm_form),
            SwarmLocatorFormNarrowing::DeploymentScoped(scoped)
        );
    }

    for swarm_form in SwarmLocatorForm::ALL {
        match DeploymentScopedLocatorForm::narrow_swarm_locator_form(swarm_form) {
            SwarmLocatorFormNarrowing::RootOnly(returned_form) => {
                assert_eq!(returned_form, swarm_form);
                assert_eq!(returned_form.scope(), SwarmLocatorScope::RootOnly);
                root_only_partition.push(returned_form);
            }
            SwarmLocatorFormNarrowing::DeploymentScoped(narrowed) => {
                assert_eq!(narrowed.to_swarm_locator_form(), swarm_form);
                assert_ne!(swarm_form.scope(), SwarmLocatorScope::RootOnly);
                deployment_partition.push(narrowed);
            }
        }
    }

    // Assert
    assert_eq!(widened_swarm_set.len(), 16);
    assert_eq!(widened_query_set.len(), 16);
    assert_eq!(root_only_partition.len(), 8);
    assert_eq!(deployment_partition.len(), 16);
    assert_eq!(
        deployment_partition
            .into_iter()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>(),
        DeploymentScopedLocatorForm::ALL
    );
} // deployment_scoped_locator_form_partitions_swarm_forms_and_widens_without_root_only

fn assert_strictly_ascending_and_btreeset_roundtrip<T: Copy + Ord + std::fmt::Debug>(all: &[T]) {
    for pair in all.windows(2) {
        if let [left, right] = pair {
            assert!(left < right, "{left:?} must precede {right:?}");
        }
    }
    let collected: Vec<T> = all
        .iter()
        .copied()
        .rev()
        .collect::<BTreeSet<T>>()
        .into_iter()
        .collect();
    assert_eq!(collected.as_slice(), all);
}

/// Covers: SW-02@v2, BS16@v2, BS20@v2, BRANCH-CLOSED-SET-ORDER@v2
/// Contract: every closed-set ALL slice in declaration is strictly ascending under derived Ord and wire_code, reproduces ALL when reversed into BTreeSet, and orders parameterized sums and bounded candidate limits deterministically under Ord.
/// Arrange: ALL slices of all seven closed identifier enums and all four closed bounded form-descriptor enums (including DeploymentScopedLocatorForm), plus SwarmLocatorFormNarrowing, DiscoveryDeclaredMember, DiscoveryPerSourceCandidateLimit, and DiscoveryAggregatedCandidateLimit values.
/// Act: check adjacent Ord/wire_code monotonicity, reverse-insert into BTreeSet, and compare parameterized variants and bounded limits differing by discriminant, field, or magnitude.
/// Assert: all eleven ALL slices have exact expected lengths (7, 5, 2, 1, 1, 1, 1, 16, 24, 60, 8), strictly ascend under Ord, reproduce ALL from BTreeSet, and order parameterized sums and bounded candidate limits deterministically.
#[test]
fn all_closed_sets_strictly_ascend_under_derived_ord_and_reproduce_all_in_btreeset() {
    // Arrange
    let root_bt_ct_ff = DiscoveryLocatorQueryForm::RootOnly {
        locator_kind: SwarmLocatorKind::BitTorrentV1,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let root_merkle_ct_ff = DiscoveryLocatorQueryForm::RootOnly {
        locator_kind: SwarmLocatorKind::MerkleStreamNative,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let root_bt_bao_ff = DiscoveryLocatorQueryForm::RootOnly {
        locator_kind: SwarmLocatorKind::BitTorrentV1,
        scheme_id: CommitmentSchemeId::Blake3Bao1k,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let root_bt_ct_evm = DiscoveryLocatorQueryForm::RootOnly {
        locator_kind: SwarmLocatorKind::BitTorrentV1,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::EvmAbi,
    };
    let cipher_bt_ct_ff = DiscoveryLocatorQueryForm::DeploymentCiphertext {
        locator_kind: SwarmLocatorKind::BitTorrentV1,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
    };
    let sidecar_bt_ct_ff = DiscoveryLocatorQueryForm::DeploymentSidecar {
        locator_kind: SwarmLocatorKind::BitTorrentV1,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        parameter_set_digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
    };
    let member_obs_local_ct_ff = DiscoveryMemberOutputForm::ObservedUnfiltered {
        source: DiscoveryIdentifier::Local,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let member_lan_local_ct_ff = DiscoveryMemberOutputForm::LocalNetwork {
        source: DiscoveryIdentifier::Local,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let member_wan_local_ct_ff = DiscoveryMemberOutputForm::GlobalUnicast {
        source: DiscoveryIdentifier::Local,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let member_obs_dht_ct_ff = DiscoveryMemberOutputForm::ObservedUnfiltered {
        source: DiscoveryIdentifier::Dht,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let member_obs_local_bao_ff = DiscoveryMemberOutputForm::ObservedUnfiltered {
        source: DiscoveryIdentifier::Local,
        scheme_id: CommitmentSchemeId::Blake3Bao1k,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let member_obs_local_ct_evm = DiscoveryMemberOutputForm::ObservedUnfiltered {
        source: DiscoveryIdentifier::Local,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::EvmAbi,
    };
    let set_lan_ct_ff = DiscoveryCandidatePeerSetForm::LocalNetwork {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let set_wan_ct_ff = DiscoveryCandidatePeerSetForm::GlobalUnicast {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let set_lan_bao_ff = DiscoveryCandidatePeerSetForm::LocalNetwork {
        scheme_id: CommitmentSchemeId::Blake3Bao1k,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let set_lan_ct_evm = DiscoveryCandidatePeerSetForm::LocalNetwork {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::EvmAbi,
    };

    // Act
    let locator_form_count = DiscoveryLocatorQueryForm::ALL.len();
    let member_form_count = DiscoveryMemberOutputForm::ALL.len();
    let stage_form_count = DiscoveryCandidatePeerSetForm::ALL.len();

    // Assert
    assert_eq!(DiscoveryDeclarationDomain::ALL.len(), 7);
    assert_eq!(DiscoveryIdentifier::ALL.len(), 5);
    assert_eq!(DiscoveryAdmittedPeerPolicy::ALL.len(), 2);
    assert_eq!(DiscoveryInputSlot::ALL.len(), 1);
    assert_eq!(DiscoveryOutputSlot::ALL.len(), 1);
    assert_eq!(DiscoveryEffectPosture::ALL.len(), 1);
    assert_eq!(DiscoveryCrashRepetition::ALL.len(), 1);
    assert_eq!(locator_form_count, 24);
    assert_eq!(member_form_count, 60);
    assert_eq!(stage_form_count, 8);

    assert_strictly_ascending_and_btreeset_roundtrip(&DiscoveryDeclarationDomain::ALL);
    assert_strictly_ascending_and_btreeset_roundtrip(&DiscoveryIdentifier::ALL);
    assert_strictly_ascending_and_btreeset_roundtrip(&DiscoveryAdmittedPeerPolicy::ALL);
    assert_strictly_ascending_and_btreeset_roundtrip(&DiscoveryInputSlot::ALL);
    assert_strictly_ascending_and_btreeset_roundtrip(&DiscoveryOutputSlot::ALL);
    assert_strictly_ascending_and_btreeset_roundtrip(&DiscoveryEffectPosture::ALL);
    assert_strictly_ascending_and_btreeset_roundtrip(&DiscoveryCrashRepetition::ALL);
    assert_strictly_ascending_and_btreeset_roundtrip(&DiscoveryLocatorQueryForm::ALL);
    assert_strictly_ascending_and_btreeset_roundtrip(&DiscoveryMemberOutputForm::ALL);
    assert_strictly_ascending_and_btreeset_roundtrip(&DiscoveryCandidatePeerSetForm::ALL);

    for pair in DiscoveryDeclarationDomain::ALL.windows(2) {
        if let [a, b] = pair {
            assert!(a.wire_code() < b.wire_code());
        }
    }
    for pair in DiscoveryIdentifier::ALL.windows(2) {
        if let [a, b] = pair {
            assert!(a.wire_code() < b.wire_code());
        }
    }
    for pair in DiscoveryAdmittedPeerPolicy::ALL.windows(2) {
        if let [a, b] = pair {
            assert!(a.wire_code() < b.wire_code());
        }
    }
    assert!(root_bt_ct_ff < cipher_bt_ct_ff);
    assert!(cipher_bt_ct_ff < sidecar_bt_ct_ff);
    assert!(root_bt_ct_ff < root_merkle_ct_ff);
    assert!(root_bt_ct_ff < root_bt_bao_ff);
    assert!(root_bt_ct_ff < root_bt_ct_evm);
    assert!(member_obs_local_ct_ff < member_lan_local_ct_ff);
    assert!(member_lan_local_ct_ff < member_wan_local_ct_ff);
    assert!(member_obs_local_ct_ff < member_obs_dht_ct_ff);
    assert!(member_obs_local_ct_ff < member_obs_local_bao_ff);
    assert!(member_obs_local_ct_ff < member_obs_local_ct_evm);
    assert!(set_lan_ct_ff < set_wan_ct_ff);
    assert!(set_lan_ct_ff < set_lan_bao_ff);
    assert!(set_lan_ct_ff < set_lan_ct_evm);

    assert_eq!(DeploymentScopedLocatorForm::ALL.len(), 16);
    assert_strictly_ascending_and_btreeset_roundtrip(&DeploymentScopedLocatorForm::ALL);
    let narrowing_root =
        SwarmLocatorFormNarrowing::RootOnly(SwarmLocatorForm::BitTorrentV1RootOnly {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: SwarmCodecKind::FieldFrame,
        });
    let narrowing_scoped_low =
        SwarmLocatorFormNarrowing::DeploymentScoped(DeploymentScopedLocatorForm::ALL[0]);
    let narrowing_scoped_high =
        SwarmLocatorFormNarrowing::DeploymentScoped(DeploymentScopedLocatorForm::ALL[15]);
    assert!(narrowing_root < narrowing_scoped_low);
    assert!(narrowing_scoped_low < narrowing_scoped_high);

    let per_source_mid =
        build_discovery_per_source_candidate_limit(DiscoveryPerSourceCandidateLimitOverrides {
            limit: Some(128),
        });
    assert!(DiscoveryPerSourceCandidateLimit::MIN < per_source_mid);
    assert!(per_source_mid < DiscoveryPerSourceCandidateLimit::MAX);

    let agg_mid =
        build_discovery_aggregated_candidate_limit(DiscoveryAggregatedCandidateLimitOverrides {
            limit: Some(512),
        });
    assert!(DiscoveryAggregatedCandidateLimit::MIN < agg_mid);
    assert!(agg_mid < DiscoveryAggregatedCandidateLimit::MAX);

    let soft_seeder = build_seeder_map_inner_chain_read_expectation(
        SeederMapInnerChainReadExpectationOverrides {
            minimum_settlement_tier: Some(SettlementTierIdentifier::Soft),
            ..Default::default()
        },
    );
    let hard_seeder = build_seeder_map_inner_chain_read_expectation(
        SeederMapInnerChainReadExpectationOverrides {
            minimum_settlement_tier: Some(SettlementTierIdentifier::Hard),
            ..Default::default()
        },
    );
    let declared_members = [
        DiscoveryDeclaredMember::Local,
        DiscoveryDeclaredMember::Dht,
        DiscoveryDeclaredMember::Pex,
        DiscoveryDeclaredMember::Tracker,
        DiscoveryDeclaredMember::SeederMap(soft_seeder),
        DiscoveryDeclaredMember::SeederMap(hard_seeder),
    ];
    for pair in declared_members.windows(2) {
        if let [left, right] = pair {
            assert!(left < right);
        }
    }
} // all_closed_sets_strictly_ascend_under_derived_ord_and_reproduce_all_in_btreeset
