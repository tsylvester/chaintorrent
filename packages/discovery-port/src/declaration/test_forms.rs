//! Unit tests proving closed form-descriptor bijections, scope projections, and input-slot scheme inheritance for [`super`].

use std::collections::BTreeSet;

use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, ParameterSetDigestFormDescriptor,
};
use protocol_products::merkle_commitment::CommitmentSchemeId;
use protocol_products::swarm_locators::{
    CandidatePeerForm, CandidatePeerPolicy, SwarmCodecKind, SwarmLocatorForm, SwarmLocatorKind,
    SwarmLocatorScope,
};

use super::{
    DiscoveryAdmittedPeerPolicy, DiscoveryCandidatePeerSetForm, DiscoveryIdentifier,
    DiscoveryInputSlot, DiscoveryLocatorQueryForm, DiscoveryMemberOutputForm,
};

/// Covers: BS20, BRANCH-QUERY-FORM-SWARM-BIJECTION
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

/// Covers: BS20, BRANCH-QUERY-FORM-ROOT-ONLY-PROJECTIONS, BRANCH-QUERY-FORM-DEPLOYMENT-SCOPED-PROJECTIONS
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

/// Covers: SW-02, BS16, BRANCH-MEMBER-OUTPUT-FORM-INHERITANCE-AND-PROJECTIONS, BRANCH-CANDIDATE-SET-FORM-INHERITANCE-AND-PROJECTIONS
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
