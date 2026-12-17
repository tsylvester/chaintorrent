//! Unit tests for declaration-scope validation, member slot/codec checks, and pre-run fold admission in [`super`].

use std::collections::{BTreeMap, BTreeSet};

use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, ParameterSetDigestFormDescriptor, SettlementTierIdentifier,
};
use protocol_products::merkle_commitment::CommitmentSchemeId;
use protocol_products::swarm_locators::{
    CandidatePeerPolicy, SwarmCodecKind, SwarmLocatorForm, SwarmLocatorKind,
};

use crate::declaration::{
    DiscoveryAdmittedPeerPolicy, DiscoveryCandidatePeerSetForm, DiscoveryDeclarationOverrides,
    DiscoveryIdentifier, DiscoveryInnerServiceExpectation, DiscoveryInputSlot,
    DiscoveryLocatorQueryForm, DiscoveryMemberOutputForm, DiscoveryOutputSlot,
    DiscoveryStagePlanParamsOverrides, SeederMapInnerChainReadExpectationOverrides,
    build_discovery_declaration, build_discovery_stage_plan_params,
    build_seeder_map_inner_chain_read_expectation,
};

use super::{
    AcceptDiscoveryDepsOverrides, AcceptDiscoveryParamsOverrides, AcceptDiscoveryPayloadOverrides,
    DiscoveryAcceptanceDeclarations, DiscoveryAcceptanceMode, DiscoveryAcceptedForms,
    DiscoveryCompositionRefusal, SeederMapChainServiceFormsOverrides, accept_discovery,
    build_accept_discovery_deps, build_accept_discovery_params, build_accept_discovery_payload,
    build_seeder_map_chain_service_forms,
};

/// Covers: IC-05, SW-02, BRANCH-SINGLE-MEMBER-UNCONFIGURED
/// Contract: accept_discovery refuses a SingleMember declaration whose identifier is absent from stage_plan_params.configured_sources().
/// Arrange: SingleMember Local declaration evaluated against a stage plan configuring only Dht and Tracker.
/// Act: invoke accept_discovery with the unconfigured SingleMember Local declaration.
/// Assert: returns Err(DiscoveryCompositionRefusal::UnconfiguredMemberDeclaration { member: DiscoveryIdentifier::Local }).
#[test]
fn accept_discovery_refuses_unconfigured_single_member_declaration() {
    // Arrange
    let deps = build_accept_discovery_deps(AcceptDiscoveryDepsOverrides::default());
    let local_declaration = build_discovery_declaration(DiscoveryDeclarationOverrides {
        identifier: Some(DiscoveryIdentifier::Local),
        ..DiscoveryDeclarationOverrides::default()
    });
    let stage_plan_params = build_discovery_stage_plan_params(DiscoveryStagePlanParamsOverrides {
        configured_sources: Some(BTreeSet::from([
            DiscoveryIdentifier::Dht,
            DiscoveryIdentifier::Tracker,
        ])),
        ..DiscoveryStagePlanParamsOverrides::default()
    });
    let params = build_accept_discovery_params(AcceptDiscoveryParamsOverrides {
        declarations: Some(DiscoveryAcceptanceDeclarations::SingleMember(
            local_declaration,
        )),
        stage_plan_params: Some(stage_plan_params),
        ..AcceptDiscoveryParamsOverrides::default()
    });
    let payload = build_accept_discovery_payload(AcceptDiscoveryPayloadOverrides::default());

    // Act
    let outcome = accept_discovery(&deps, params, payload);

    // Assert
    assert_eq!(
        outcome,
        Err(DiscoveryCompositionRefusal::UnconfiguredMemberDeclaration {
            member: DiscoveryIdentifier::Local,
        })
    );
} // accept_discovery_refuses_unconfigured_single_member_declaration

/// Covers: IC-05, SW-02, BRANCH-STAGE-DECLARATION-KEY-MISMATCH
/// Contract: accept_discovery fails closed on the lowest-ordered BTreeMap key whose declaration.identifier() disagrees with its map key, ahead of unconfigured-entry checks.
/// Arrange: ConfiguredStage with matching unconfigured Local -> Local plus two key mismatches Pex -> Dht and Tracker -> Pex under configured_sources {Tracker}.
/// Act: invoke accept_discovery over the ConfiguredStage map.
/// Assert: returns Err(DeclarationKeyIdentifierMismatch { map_key: Pex, declared_identifier: Dht }), proving key-mismatch scan precedes unconfigured-entry scan and selects the lowest mismatched key.
#[test]
fn accept_discovery_refuses_lowest_ordered_stage_declaration_key_mismatch() {
    // Arrange
    let deps = build_accept_discovery_deps(AcceptDiscoveryDepsOverrides::default());
    let local_matching = build_discovery_declaration(DiscoveryDeclarationOverrides {
        identifier: Some(DiscoveryIdentifier::Local),
        ..DiscoveryDeclarationOverrides::default()
    });
    let dht_under_pex = build_discovery_declaration(DiscoveryDeclarationOverrides {
        identifier: Some(DiscoveryIdentifier::Dht),
        ..DiscoveryDeclarationOverrides::default()
    });
    let pex_under_tracker = build_discovery_declaration(DiscoveryDeclarationOverrides {
        identifier: Some(DiscoveryIdentifier::Pex),
        ..DiscoveryDeclarationOverrides::default()
    });
    let stage_plan_params = build_discovery_stage_plan_params(DiscoveryStagePlanParamsOverrides {
        configured_sources: Some(BTreeSet::from([DiscoveryIdentifier::Tracker])),
        ..DiscoveryStagePlanParamsOverrides::default()
    });
    let params = build_accept_discovery_params(AcceptDiscoveryParamsOverrides {
        declarations: Some(DiscoveryAcceptanceDeclarations::ConfiguredStage(
            BTreeMap::from([
                (DiscoveryIdentifier::Local, local_matching),
                (DiscoveryIdentifier::Pex, dht_under_pex),
                (DiscoveryIdentifier::Tracker, pex_under_tracker),
            ]),
        )),
        stage_plan_params: Some(stage_plan_params),
        ..AcceptDiscoveryParamsOverrides::default()
    });
    let payload = build_accept_discovery_payload(AcceptDiscoveryPayloadOverrides::default());

    // Act
    let outcome = accept_discovery(&deps, params, payload);

    // Assert
    assert_eq!(
        outcome,
        Err(
            DiscoveryCompositionRefusal::DeclarationKeyIdentifierMismatch {
                map_key: DiscoveryIdentifier::Pex,
                declared_identifier: DiscoveryIdentifier::Dht,
            }
        )
    );
} // accept_discovery_refuses_lowest_ordered_stage_declaration_key_mismatch

/// Covers: IC-05, SW-02, BRANCH-STAGE-UNCONFIGURED-DECLARATION-ENTRY
/// Contract: when every ConfiguredStage entry matches its key, accept_discovery refuses the lowest-ordered entry absent from stage_plan_params.configured_sources().
/// Arrange: ConfiguredStage holding valid Dht, Pex, and Tracker declarations evaluated against stage_plan_params configuring only Tracker.
/// Act: invoke accept_discovery over the ConfiguredStage map containing two unconfigured entries (Dht and Pex).
/// Assert: returns Err(DiscoveryCompositionRefusal::UnconfiguredMemberDeclaration { member: DiscoveryIdentifier::Dht }).
#[test]
fn accept_discovery_refuses_lowest_ordered_unconfigured_stage_declaration_entry() {
    // Arrange
    let deps = build_accept_discovery_deps(AcceptDiscoveryDepsOverrides::default());
    let dht_decl = build_discovery_declaration(DiscoveryDeclarationOverrides {
        identifier: Some(DiscoveryIdentifier::Dht),
        ..DiscoveryDeclarationOverrides::default()
    });
    let pex_decl = build_discovery_declaration(DiscoveryDeclarationOverrides {
        identifier: Some(DiscoveryIdentifier::Pex),
        ..DiscoveryDeclarationOverrides::default()
    });
    let tracker_decl = build_discovery_declaration(DiscoveryDeclarationOverrides {
        identifier: Some(DiscoveryIdentifier::Tracker),
        ..DiscoveryDeclarationOverrides::default()
    });
    let stage_plan_params = build_discovery_stage_plan_params(DiscoveryStagePlanParamsOverrides {
        configured_sources: Some(BTreeSet::from([DiscoveryIdentifier::Tracker])),
        ..DiscoveryStagePlanParamsOverrides::default()
    });
    let params = build_accept_discovery_params(AcceptDiscoveryParamsOverrides {
        declarations: Some(DiscoveryAcceptanceDeclarations::ConfiguredStage(
            BTreeMap::from([
                (DiscoveryIdentifier::Dht, dht_decl),
                (DiscoveryIdentifier::Pex, pex_decl),
                (DiscoveryIdentifier::Tracker, tracker_decl),
            ]),
        )),
        stage_plan_params: Some(stage_plan_params),
        ..AcceptDiscoveryParamsOverrides::default()
    });
    let payload = build_accept_discovery_payload(AcceptDiscoveryPayloadOverrides::default());

    // Act
    let outcome = accept_discovery(&deps, params, payload);

    // Assert
    assert_eq!(
        outcome,
        Err(DiscoveryCompositionRefusal::UnconfiguredMemberDeclaration {
            member: DiscoveryIdentifier::Dht,
        })
    );
} // accept_discovery_refuses_lowest_ordered_unconfigured_stage_declaration_entry

/// Covers: IC-05, SW-02, BRANCH-STAGE-MISSING-CONFIGURED-DECLARATION
/// Contract: when every ConfiguredStage entry matches its key and belongs to configured_sources, accept_discovery refuses the lowest-ordered configured source missing from declarations.
/// Arrange: stage_plan_params configuring Local, Dht, and Tracker, while ConfiguredStage supplies only Dht.
/// Act: invoke accept_discovery over the incomplete ConfiguredStage map.
/// Assert: returns Err(DiscoveryCompositionRefusal::MissingConfiguredMemberDeclaration { member: DiscoveryIdentifier::Local }).
#[test]
fn accept_discovery_refuses_lowest_ordered_missing_configured_stage_declaration() {
    // Arrange
    let deps = build_accept_discovery_deps(AcceptDiscoveryDepsOverrides::default());
    let dht_decl = build_discovery_declaration(DiscoveryDeclarationOverrides {
        identifier: Some(DiscoveryIdentifier::Dht),
        ..DiscoveryDeclarationOverrides::default()
    });
    let stage_plan_params = build_discovery_stage_plan_params(DiscoveryStagePlanParamsOverrides {
        configured_sources: Some(BTreeSet::from([
            DiscoveryIdentifier::Local,
            DiscoveryIdentifier::Dht,
            DiscoveryIdentifier::Tracker,
        ])),
        ..DiscoveryStagePlanParamsOverrides::default()
    });
    let params = build_accept_discovery_params(AcceptDiscoveryParamsOverrides {
        declarations: Some(DiscoveryAcceptanceDeclarations::ConfiguredStage(
            BTreeMap::from([(DiscoveryIdentifier::Dht, dht_decl)]),
        )),
        stage_plan_params: Some(stage_plan_params),
        ..AcceptDiscoveryParamsOverrides::default()
    });
    let payload = build_accept_discovery_payload(AcceptDiscoveryPayloadOverrides::default());

    // Act
    let outcome = accept_discovery(&deps, params, payload);

    // Assert
    assert_eq!(
        outcome,
        Err(
            DiscoveryCompositionRefusal::MissingConfiguredMemberDeclaration {
                member: DiscoveryIdentifier::Local,
            }
        )
    );
} // accept_discovery_refuses_lowest_ordered_missing_configured_stage_declaration

/// Covers: IC-05, SW-02, BS20, BRANCH-MEMBER-UNACCEPTED-QUERY-FORM
/// Contract: accept_discovery refuses the lowest-ordered evaluated member declaration that does not accept payload.query_form on DiscoveryInputSlot::LocatorQuery.
/// Arrange: ConfiguredStage {Dht, Tracker} where both members accept only BitTorrentV1 RootOnly FieldFrame, queried with a DeploymentSidecar Blake3Bao1k form.
/// Act: invoke accept_discovery with the unaccepted DeploymentSidecar query form.
/// Assert: returns Err(UnacceptedLocatorQueryForm { member: Dht, slot: LocatorQuery, rejected_form }).
#[test]
fn accept_discovery_refuses_lowest_ordered_member_unaccepted_query_form() {
    // Arrange
    let deps = build_accept_discovery_deps(AcceptDiscoveryDepsOverrides::default());
    let accepted_only_root = DiscoveryLocatorQueryForm::RootOnly {
        locator_kind: SwarmLocatorKind::BitTorrentV1,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let rejected_form = DiscoveryLocatorQueryForm::DeploymentSidecar {
        locator_kind: SwarmLocatorKind::MerkleStreamNative,
        scheme_id: CommitmentSchemeId::Blake3Bao1k,
        codec_kind: SwarmCodecKind::EvmAbi,
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        parameter_set_digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
    };
    let dht_decl = build_discovery_declaration(DiscoveryDeclarationOverrides {
        identifier: Some(DiscoveryIdentifier::Dht),
        accepted_query_forms: Some(BTreeSet::from([accepted_only_root])),
        ..DiscoveryDeclarationOverrides::default()
    });
    let tracker_decl = build_discovery_declaration(DiscoveryDeclarationOverrides {
        identifier: Some(DiscoveryIdentifier::Tracker),
        accepted_query_forms: Some(BTreeSet::from([accepted_only_root])),
        ..DiscoveryDeclarationOverrides::default()
    });
    let stage_plan_params = build_discovery_stage_plan_params(DiscoveryStagePlanParamsOverrides {
        configured_sources: Some(BTreeSet::from([
            DiscoveryIdentifier::Dht,
            DiscoveryIdentifier::Tracker,
        ])),
        ..DiscoveryStagePlanParamsOverrides::default()
    });
    let params = build_accept_discovery_params(AcceptDiscoveryParamsOverrides {
        declarations: Some(DiscoveryAcceptanceDeclarations::ConfiguredStage(
            BTreeMap::from([
                (DiscoveryIdentifier::Dht, dht_decl),
                (DiscoveryIdentifier::Tracker, tracker_decl),
            ]),
        )),
        stage_plan_params: Some(stage_plan_params),
        ..AcceptDiscoveryParamsOverrides::default()
    });
    let payload = build_accept_discovery_payload(AcceptDiscoveryPayloadOverrides {
        query_form: Some(rejected_form),
        ..AcceptDiscoveryPayloadOverrides::default()
    });

    // Act
    let outcome = accept_discovery(&deps, params, payload);

    // Assert
    assert_eq!(
        outcome,
        Err(DiscoveryCompositionRefusal::UnacceptedLocatorQueryForm {
            member: DiscoveryIdentifier::Dht,
            slot: DiscoveryInputSlot::LocatorQuery,
            rejected_form,
        })
    );
} // accept_discovery_refuses_lowest_ordered_member_unaccepted_query_form

/// Covers: IC-05, SW-02, BRANCH-MEMBER-UNSUPPORTED-OUTPUT-CODEC
/// Contract: when an evaluated member accepts payload.query_form, accept_discovery refuses when stage_plan_params.output_codec_kind() is absent from declaration.supported_output_codecs().
/// Arrange: ConfiguredStage {Dht, Tracker} where Dht supports both codecs and Tracker supports only FieldFrame, evaluated against a stage plan requesting EvmAbi output codec.
/// Act: invoke accept_discovery with the EvmAbi stage output codec.
/// Assert: Dht passes and Tracker fails closed with Err(UnsupportedMemberOutputCodec { member: Tracker, slot: CandidatePeerSet, requested_codec: EvmAbi }).
#[test]
fn accept_discovery_refuses_member_unsupported_output_codec() {
    // Arrange
    let deps = build_accept_discovery_deps(AcceptDiscoveryDepsOverrides::default());
    let query_form = DiscoveryLocatorQueryForm::RootOnly {
        locator_kind: SwarmLocatorKind::BitTorrentV1,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let dht_decl = build_discovery_declaration(DiscoveryDeclarationOverrides {
        identifier: Some(DiscoveryIdentifier::Dht),
        accepted_query_forms: Some(BTreeSet::from([query_form])),
        supported_output_codecs: Some(BTreeSet::from([
            SwarmCodecKind::FieldFrame,
            SwarmCodecKind::EvmAbi,
        ])),
        ..DiscoveryDeclarationOverrides::default()
    });
    let tracker_decl = build_discovery_declaration(DiscoveryDeclarationOverrides {
        identifier: Some(DiscoveryIdentifier::Tracker),
        accepted_query_forms: Some(BTreeSet::from([query_form])),
        supported_output_codecs: Some(BTreeSet::from([SwarmCodecKind::FieldFrame])),
        ..DiscoveryDeclarationOverrides::default()
    });
    let stage_plan_params = build_discovery_stage_plan_params(DiscoveryStagePlanParamsOverrides {
        configured_sources: Some(BTreeSet::from([
            DiscoveryIdentifier::Dht,
            DiscoveryIdentifier::Tracker,
        ])),
        output_codec_kind: Some(SwarmCodecKind::EvmAbi),
        ..DiscoveryStagePlanParamsOverrides::default()
    });
    let params = build_accept_discovery_params(AcceptDiscoveryParamsOverrides {
        declarations: Some(DiscoveryAcceptanceDeclarations::ConfiguredStage(
            BTreeMap::from([
                (DiscoveryIdentifier::Dht, dht_decl),
                (DiscoveryIdentifier::Tracker, tracker_decl),
            ]),
        )),
        stage_plan_params: Some(stage_plan_params),
        ..AcceptDiscoveryParamsOverrides::default()
    });
    let payload = build_accept_discovery_payload(AcceptDiscoveryPayloadOverrides {
        query_form: Some(query_form),
        ..AcceptDiscoveryPayloadOverrides::default()
    });

    // Act
    let outcome = accept_discovery(&deps, params, payload);

    // Assert
    assert_eq!(
        outcome,
        Err(DiscoveryCompositionRefusal::UnsupportedMemberOutputCodec {
            member: DiscoveryIdentifier::Tracker,
            slot: DiscoveryOutputSlot::CandidatePeerSet,
            requested_codec: SwarmCodecKind::EvmAbi,
        })
    );
} // accept_discovery_refuses_member_unsupported_output_codec

/// Covers: IC-05, SW-02, BS16, BS20, BRANCH-ACCEPT-PRE-RUN-FOLD
/// Contract: in PreRunFold mode, accept_discovery admits compatible declarations and chain-service forms, preserving member CandidatePeerPolicy and min(member, stage) ceilings while projecting admitted stage output forms.
/// Arrange: ConfiguredStage {Dht (ObservedUnfiltered, limit 64), SeederMap (GlobalUnicastAdmitted, limit 200)} under LocalNetwork stage plan (per-source limit 128, aggregated limit 300, EvmAbi output codec, Hard tier) and DeploymentSidecar Blake3Bao1k FieldFrame query.
/// Act: invoke accept_discovery in DiscoveryAcceptanceMode::PreRunFold.
/// Assert: returns Ok(DiscoveryAcceptedForms) with DeploymentSidecar identity forms, Blake3Bao1k inherited scheme, ObservedUnfiltered Dht (ceiling 64), GlobalUnicast SeederMap (ceiling 128), and LocalNetwork EvmAbi stage output form (aggregated ceiling 300).
#[test]
fn accept_discovery_admits_pre_run_fold_and_projects_member_and_stage_forms() {
    // Arrange
    let deps = build_accept_discovery_deps(AcceptDiscoveryDepsOverrides::default());
    let query_form = DiscoveryLocatorQueryForm::DeploymentSidecar {
        locator_kind: SwarmLocatorKind::MerkleStreamNative,
        scheme_id: CommitmentSchemeId::Blake3Bao1k,
        codec_kind: SwarmCodecKind::FieldFrame,
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        parameter_set_digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
    };
    let chain_sidecar_form = SwarmLocatorForm::BitTorrentV1DeploymentSidecar {
        scheme_id: CommitmentSchemeId::Blake3Bao1k,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let dht_decl = build_discovery_declaration(DiscoveryDeclarationOverrides {
        identifier: Some(DiscoveryIdentifier::Dht),
        accepted_query_forms: Some(BTreeSet::from([query_form])),
        emission_policy: Some(CandidatePeerPolicy::ObservedUnfiltered),
        max_candidates_per_query: Some(64),
        ..DiscoveryDeclarationOverrides::default()
    });
    let seeder_expectation = build_seeder_map_inner_chain_read_expectation(
        SeederMapInnerChainReadExpectationOverrides {
            minimum_settlement_tier: Some(SettlementTierIdentifier::Soft),
            expected_chain_locator_forms: Some(BTreeSet::from([chain_sidecar_form])),
            ..SeederMapInnerChainReadExpectationOverrides::default()
        },
    );
    let seeder_decl = build_discovery_declaration(DiscoveryDeclarationOverrides {
        identifier: Some(DiscoveryIdentifier::SeederMap),
        accepted_query_forms: Some(BTreeSet::from([query_form])),
        emission_policy: Some(CandidatePeerPolicy::GlobalUnicastAdmitted),
        max_candidates_per_query: Some(200),
        inner_service_expectation: Some(DiscoveryInnerServiceExpectation::SeederMapChainLocators(
            seeder_expectation,
        )),
        ..DiscoveryDeclarationOverrides::default()
    });
    let stage_plan_params = build_discovery_stage_plan_params(DiscoveryStagePlanParamsOverrides {
        configured_sources: Some(BTreeSet::from([
            DiscoveryIdentifier::Dht,
            DiscoveryIdentifier::SeederMap,
        ])),
        admitted_peer_policy: Some(DiscoveryAdmittedPeerPolicy::LocalNetwork),
        output_codec_kind: Some(SwarmCodecKind::EvmAbi),
        max_candidates_per_source: Some(128),
        max_aggregated_candidates: Some(300),
        minimum_seeder_map_settlement_tier: Some(SettlementTierIdentifier::Hard),
    });
    let chain_service = build_seeder_map_chain_service_forms(SeederMapChainServiceFormsOverrides {
        available_settlement_tiers: Some(BTreeSet::from([
            SettlementTierIdentifier::Hard,
            SettlementTierIdentifier::Settled,
        ])),
        emitted_chain_locator_forms: Some(BTreeSet::from([chain_sidecar_form])),
        ..SeederMapChainServiceFormsOverrides::default()
    });
    let params = build_accept_discovery_params(AcceptDiscoveryParamsOverrides {
        declarations: Some(DiscoveryAcceptanceDeclarations::ConfiguredStage(
            BTreeMap::from([
                (DiscoveryIdentifier::Dht, dht_decl),
                (DiscoveryIdentifier::SeederMap, seeder_decl),
            ]),
        )),
        stage_plan_params: Some(stage_plan_params),
        seeder_map_chain_service: Some(Some(chain_service)),
    });
    let payload = build_accept_discovery_payload(AcceptDiscoveryPayloadOverrides {
        query_form: Some(query_form),
        mode: Some(DiscoveryAcceptanceMode::PreRunFold),
    });

    // Act
    let outcome = accept_discovery(&deps, params, payload);

    // Assert
    assert_eq!(
        outcome,
        Ok(DiscoveryAcceptedForms {
            input_slot: DiscoveryInputSlot::LocatorQuery,
            admitted_query_form: query_form,
            inherited_scheme_id: CommitmentSchemeId::Blake3Bao1k,
            deployment_id_form: Some(DeploymentIdFormDescriptor::CanonicalBytes64),
            parameter_set_digest_form: Some(ParameterSetDigestFormDescriptor::CanonicalBytes64),
            member_output_forms: BTreeMap::from([
                (
                    DiscoveryIdentifier::Dht,
                    DiscoveryMemberOutputForm::ObservedUnfiltered {
                        source: DiscoveryIdentifier::Dht,
                        scheme_id: CommitmentSchemeId::Blake3Bao1k,
                        codec_kind: SwarmCodecKind::EvmAbi,
                    },
                ),
                (
                    DiscoveryIdentifier::SeederMap,
                    DiscoveryMemberOutputForm::GlobalUnicast {
                        source: DiscoveryIdentifier::SeederMap,
                        scheme_id: CommitmentSchemeId::Blake3Bao1k,
                        codec_kind: SwarmCodecKind::EvmAbi,
                    },
                ),
            ]),
            effective_member_candidate_limits: BTreeMap::from([
                (DiscoveryIdentifier::Dht, 64),
                (DiscoveryIdentifier::SeederMap, 128),
            ]),
            output_slot: DiscoveryOutputSlot::CandidatePeerSet,
            stage_output_form: DiscoveryCandidatePeerSetForm::LocalNetwork {
                scheme_id: CommitmentSchemeId::Blake3Bao1k,
                codec_kind: SwarmCodecKind::EvmAbi,
            },
            effective_aggregated_candidate_limit: 300,
        })
    );
} // accept_discovery_admits_pre_run_fold_and_projects_member_and_stage_forms
